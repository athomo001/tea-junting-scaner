package checks_test

import (
	"strings"
	"testing"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
)

func TestCheckPuertoExpuesto_PuertoSensibleGeneraSignalAlta(t *testing.T) {
	casos := map[int]string{22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis"}
	for puerto, servicio := range casos {
		signal, ok := checks.CheckPuertoExpuesto(puerto)
		if !ok {
			t.Errorf("puerto %d: ok = false, se esperaba true", puerto)
			continue
		}
		if signal.Category != domain.SignalCategoryExposedPorts {
			t.Errorf("puerto %d: Category = %q, se esperaba %q", puerto, signal.Category, domain.SignalCategoryExposedPorts)
		}
		if signal.Severity != domain.SeverityHigh {
			t.Errorf("puerto %d: Severity = %q, se esperaba high", puerto, signal.Severity)
		}
		if signal.Passive {
			t.Errorf("puerto %d: Passive = true, se esperaba false (viene del escaneo activo)", puerto)
		}
		if !strings.Contains(signal.Title, servicio) {
			t.Errorf("puerto %d: Title = %q, se esperaba que mencionara %q", puerto, signal.Title, servicio)
		}
	}
}

func TestCheckPuertoExpuesto_PuertoNoSensible_NoGeneraSignal(t *testing.T) {
	for _, puerto := range []int{80, 443, 8080, 3000, 9000} {
		if _, ok := checks.CheckPuertoExpuesto(puerto); ok {
			t.Errorf("puerto %d: ok = true, se esperaba false (no es un puerto sensible)", puerto)
		}
	}
}
