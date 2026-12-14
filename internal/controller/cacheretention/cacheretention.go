// Package cacheretention keeps, in an annotation on a cache's ImageStream,
// when each of its tags was last used, and removes tags. The builds that used
// a tag expire and are deleted, so they cannot tell later; the cache
// controllers remove the tags no build has used for their TTL.
package cacheretention

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	imagev1 "github.com/openshift/api/image/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// LastUsed returns when each of tags was last used and records it, as JSON,
// in stream's annotation key, reporting whether the annotation changed. A
// tag's last use is the newest of the one recorded, its pushes and used(tag).
// A tag with no recorded use starts at first(tag), so a TTL counts from when
// a controller first saw the tag. Tags not in tags leave the annotation.
func LastUsed(stream *imagev1.ImageStream, key string, tags []imagev1.NamedTagEventList,
	first func(tag string) time.Time, used func(imagev1.NamedTagEventList) time.Time) (map[string]time.Time, bool, error) {
	recorded := map[string]time.Time{}
	if value := stream.Annotations[key]; value != "" {
		if err := json.Unmarshal([]byte(value), &recorded); err != nil {
			return nil, false, fmt.Errorf("invalid %s annotation: %w", key, err)
		}
	}
	lastUsed := make(map[string]time.Time, len(tags))
	for _, history := range tags {
		last, seen := recorded[history.Tag]
		if !seen {
			last = first(history.Tag)
		}
		for _, item := range history.Items {
			if item.Created.After(last) {
				last = item.Created.Time
			}
		}
		if use := used(history); use.After(last) {
			last = use
		}
		lastUsed[history.Tag] = last.UTC()
	}
	value, err := json.Marshal(lastUsed)
	if err != nil {
		return nil, false, err
	}
	if stream.Annotations[key] == string(value) {
		return lastUsed, false, nil
	}
	if stream.Annotations == nil {
		stream.Annotations = map[string]string{}
	}
	stream.Annotations[key] = string(value)
	return lastUsed, true, nil
}

// Remove deletes tag from stream. Removing an ImageStreamTag removes its
// history, not just its spec entry; the registry's pruning reclaims the
// images.
func Remove(ctx context.Context, c client.Client, stream *imagev1.ImageStream, tag string) error {
	ist := &imagev1.ImageStreamTag{ObjectMeta: metav1.ObjectMeta{Namespace: stream.Namespace, Name: stream.Name + ":" + tag}}
	if err := c.Delete(ctx, ist); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}
