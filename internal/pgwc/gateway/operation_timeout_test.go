package gateway

import (
	"testing"
	"time"
)

// The policy API bounds each dedicated-bearer operation with OperationTimeout.
// It must cover the whole S5 bearer procedure, which itself outlasts the
// SGW-C's S11 wait (10 s) so the SGW-C's answer, even a failure, arrives
// first. The live canary bounded operations with procedure_timeout (5 s) and
// gave up on an ECM-IDLE UE while the SGW-C was still waiting on the MME
// (25 Nov 2026).
func TestOperationTimeoutCoversTheBearerProcedure(t *testing.T) {
	live := &Gateway{config: Config{ProcedureTimeout: 5 * time.Second}}
	if got, want := live.bearerTimeout(), bearerProcedureTimeout; got != want {
		t.Fatalf("default S5 bearer timeout = %v, want %v", got, want)
	}
	if got, want := live.OperationTimeout(), bearerProcedureTimeout+10*time.Second; got != want {
		t.Fatalf("operation budget = %v, want the S5 procedure plus two PGW-U steps (%v)", got, want)
	}
	if live.OperationTimeout() <= 10*time.Second {
		t.Fatal("the operation budget must outlast the SGW-C's 10 s S11 bearer wait")
	}
	if got, want := live.RollbackAllowance(), bearerProcedureTimeout+5*time.Second; got != want {
		t.Fatalf("rollback allowance = %v, want one S5 request and one PGW-U step (%v)", got, want)
	}

	configured := &Gateway{config: Config{ProcedureTimeout: 2 * time.Second, BearerProcedureTimeout: 20 * time.Second}}
	if configured.OperationTimeout() != 24*time.Second || configured.RollbackAllowance() != 22*time.Second {
		t.Fatalf("configured budget = %v / %v, want 24s / 22s", configured.OperationTimeout(), configured.RollbackAllowance())
	}
}
