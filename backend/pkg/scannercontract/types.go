package scannercontract

type ScannerType string

const (
	Dependency ScannerType = "dependency"
	SBOM       ScannerType = "sbom"
	Secret     ScannerType = "secret"
	Container  ScannerType = "container"
)

func (t ScannerType) Valid() bool {
	switch t {
	case Dependency, SBOM, Secret, Container:
		return true
	}
	return false
}

type Status string

const (
	Completed Status = "completed"
	Failed    Status = "failed"
	Partial   Status = "partial"
)

func (s Status) Valid() bool {
	switch s {
	case Completed, Failed, Partial:
		return true
	}
	return false
}

type Severity string

const (
	Critical Severity = "CRITICAL"
	High     Severity = "HIGH"
	Medium   Severity = "MEDIUM"
	Low      Severity = "LOW"
	Info     Severity = "INFO"
	Unknown  Severity = "UNKNOWN"
)

func (s Severity) Valid() bool {
	switch s {
	case Critical, High, Medium, Low, Info, Unknown:
		return true
	}
	return false
}
