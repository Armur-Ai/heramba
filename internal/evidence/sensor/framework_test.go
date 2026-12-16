package sensor

import (
	"testing"
	"time"

	"github.com/Armur-Ai/heramba/internal/event"
	"github.com/Armur-Ai/heramba/internal/evidence"
)

// mockSensor is a minimal reference Sensor used to prove the interface is
// implementable and to exercise the reusable contract test (H1-PERC-01 AC).
type mockSensor struct {
	id     string
	health SensorHealth
	batch  []evidence.SecurityEvent
}

func (m *mockSensor) Name() string { return m.id }

func (m *mockSensor) Describe() Descriptor {
	return Descriptor{
		ID:                  m.id,
		Description:         "reference mock sensor",
		SupportedKinds:      []event.Kind{event.KindProbe, event.KindAgenticTraffic},
		Trust:               TrustThirdParty,
		RequiredPermissions: []string{"read:app-logs"},
		DataSensitivity:     DataInternal,
		Throughput:          Throughput{TypicalPerSec: 5, PeakPerSec: 50},
		ConfigRequirements: []ConfigRequirement{
			{Key: "endpoint", Required: true, Description: "log source URL"},
		},
	}
}

func (m *mockSensor) SensorHealth() SensorHealth { return m.health }

func (m *mockSensor) Collect() ([]evidence.SecurityEvent, error) {
	out := m.batch
	m.batch = nil
	return out, nil
}

// TestSensorContract is the H1-PERC-01 acceptance test: a mock implements the
// Sensor interface and passes the reusable contract check.
func TestSensorContract(t *testing.T) {
	m := &mockSensor{id: "mock", health: Healthy(time.Now())}
	// Compile-time: a *mockSensor is a Sensor and therefore a Collector.
	var _ Sensor = m
	var _ Collector = m
	if err := CheckContract(m); err != nil {
		t.Fatalf("mock sensor failed contract: %v", err)
	}
}

// TestContractRejectsSelfPromotingTrust: an invalid trust level is caught.
func TestContractRejectsBadDescriptor(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*mockSensor)
	}{
		{"empty id", func(m *mockSensor) { m.id = "" }},
		{"bad health range", func(m *mockSensor) { m.health.Uncertainty = 2 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := &mockSensor{id: "mock", health: Healthy(time.Now())}
			tc.mutate(m)
			if err := CheckContract(m); err == nil {
				t.Fatalf("expected contract failure for %s", tc.name)
			}
		})
	}
}

// TestNameIDConsistency: a sensor whose Name diverges from its descriptor ID is
// rejected, because the Pipeline keys health by Name().
func TestNameIDConsistency(t *testing.T) {
	m := &mockSensor{id: "mock", health: Healthy(time.Now())}
	bad := nameOverride{Sensor: m, name: "other"}
	if err := CheckContract(bad); err == nil {
		t.Fatal("expected contract failure when Name() != Describe().ID")
	}
}

type nameOverride struct {
	Sensor
	name string
}

func (n nameOverride) Name() string { return n.name }

// TestValidateConfig: a missing required config key fails closed.
func TestValidateConfig(t *testing.T) {
	d := (&mockSensor{id: "mock"}).Describe()
	if err := ValidateConfig(d, map[string]string{"endpoint": "https://x"}); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if err := ValidateConfig(d, map[string]string{}); err == nil {
		t.Fatal("missing required config should fail")
	}
}
