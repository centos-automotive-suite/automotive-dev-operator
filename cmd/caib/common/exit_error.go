package caibcommon

// CannotTestExitCode is git bisect run's exit code for a revision that cannot
// be tested. It reads 1 as a bad one.
const CannotTestExitCode = 125

// BisectExitCodes is the annotation of a command that exits with
// CannotTestExitCode on every error that is not an ExitError.
const BisectExitCodes = "caib/bisect-exit-codes"

// ExitError is an error with the exit code it gives caib.
type ExitError struct {
	Err  error
	Code int
}

func (e *ExitError) Error() string { return e.Err.Error() }

func (e *ExitError) Unwrap() error { return e.Err }

// ExitCode returns the exit code.
func (e *ExitError) ExitCode() int { return e.Code }
