package buildcontract

import "testing"

func TestOperatorConfigResponseGetAutomotiveImageBuilder(t *testing.T) {
	var missing *OperatorConfigResponse
	if got := missing.GetAutomotiveImageBuilder(); got != "" {
		t.Errorf("nil response = %q, want empty", got)
	}
	if got := (&OperatorConfigResponse{}).GetAutomotiveImageBuilder(); got != "" {
		t.Errorf("empty response = %q, want empty", got)
	}
	cfg := &OperatorConfigResponse{AutomotiveImageBuilder: "quay.io/cluster/aib:v2"}
	if got := cfg.GetAutomotiveImageBuilder(); got != "quay.io/cluster/aib:v2" {
		t.Errorf("response = %q, want the reported image", got)
	}
}
