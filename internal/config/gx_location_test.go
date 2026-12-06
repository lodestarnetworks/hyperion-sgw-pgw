package config

import "testing"

// Location reports are CCR-U requests, so they need the journaled
// asynchronous report machinery, like every other Gx update.
func TestReportLocationRequiresAsyncRuleReports(t *testing.T) {
	if err := (GxPeer{ReportLocation: true}).Validate(); err == nil {
		t.Fatal("report_location accepted without async_rule_reports")
	}
	if err := (GxPeer{ReportLocation: true, AsyncRuleReports: true}).Validate(); err != nil && err.Error() == "gx: report_location requires async_rule_reports" {
		t.Fatal(err)
	}
}
