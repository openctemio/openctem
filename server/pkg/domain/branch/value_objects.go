package branch

// Type represents the branch type.
type Type string

const (
	TypeMain    Type = "main"
	TypeDevelop Type = "develop"
	TypeFeature Type = "feature"
	TypeRelease Type = "release"
	TypeHotfix  Type = "hotfix"
	TypeOther   Type = "other"
)

func (t Type) String() string {
	return string(t)
}

func (t Type) IsValid() bool {
	switch t {
	case TypeMain, TypeDevelop, TypeFeature, TypeRelease, TypeHotfix, TypeOther:
		return true
	default:
		return false
	}
}

func ParseType(s string) Type {
	switch s {
	case "main", "master":
		return TypeMain
	case "develop", "development", "dev":
		return TypeDevelop
	case "feature":
		return TypeFeature
	case "release":
		return TypeRelease
	case "hotfix":
		return TypeHotfix
	default:
		return TypeOther
	}
}

// ScanStatus represents the branch scan status.
type ScanStatus string

const (
	ScanStatusPassed     ScanStatus = "passed"
	ScanStatusFailed     ScanStatus = "failed"
	ScanStatusWarning    ScanStatus = "warning"
	ScanStatusScanning   ScanStatus = "scanning"
	ScanStatusNotScanned ScanStatus = "not_scanned"
	// ScanStatusScanned: scanned, without a verdict. Only read (LastScan),
	// never stored on a branch.
	ScanStatusScanned ScanStatus = "scanned"
)

func (s ScanStatus) String() string {
	return string(s)
}

func (s ScanStatus) IsValid() bool {
	switch s {
	case ScanStatusPassed, ScanStatusFailed, ScanStatusWarning, ScanStatusScanning, ScanStatusNotScanned, ScanStatusScanned:
		return true
	default:
		return false
	}
}

func ParseScanStatus(s string) ScanStatus {
	switch s {
	case "passed":
		return ScanStatusPassed
	case "failed":
		return ScanStatusFailed
	case "warning":
		return ScanStatusWarning
	case "scanning":
		return ScanStatusScanning
	case "scanned":
		return ScanStatusScanned
	default:
		return ScanStatusNotScanned
	}
}

// QualityGateStatus represents the quality gate status.
type QualityGateStatus string

const (
	QualityGatePassed      QualityGateStatus = "passed"
	QualityGateFailed      QualityGateStatus = "failed"
	QualityGateWarning     QualityGateStatus = "warning"
	QualityGateNotComputed QualityGateStatus = "not_computed"
)

func (q QualityGateStatus) String() string {
	return string(q)
}

func (q QualityGateStatus) IsValid() bool {
	switch q {
	case QualityGatePassed, QualityGateFailed, QualityGateWarning, QualityGateNotComputed:
		return true
	default:
		return false
	}
}

func ParseQualityGateStatus(s string) QualityGateStatus {
	switch s {
	case "passed":
		return QualityGatePassed
	case "failed":
		return QualityGateFailed
	case "warning":
		return QualityGateWarning
	default:
		return QualityGateNotComputed
	}
}

// AssumedDefaultName is what a repository row says when nobody named its
// default branch. On its own it is not a default branch.
const AssumedDefaultName = "main"

// DefaultSource is who made a branch its repository's default branch.
type DefaultSource string

const (
	// DefaultSourceAdmin: an administrator chose it (the branch API). It is
	// never replaced automatically.
	DefaultSourceAdmin DefaultSource = "admin"
	// DefaultSourceProvider: a code host import (repository sync) named it.
	DefaultSourceProvider DefaultSource = "provider"
	// DefaultSourceConnection: the organization's code host connection
	// read it from the project (GitLab's default_branch at a CI exchange).
	DefaultSourceConnection DefaultSource = "connection"
	// DefaultSourceInferred: a scan report or CI run flagged it.
	DefaultSourceInferred DefaultSource = "inferred"
)

// Valid reports whether the source is one of the known values.
func (s DefaultSource) Valid() bool {
	switch s {
	case DefaultSourceAdmin, DefaultSourceProvider, DefaultSourceConnection, DefaultSourceInferred:
		return true
	}
	return false
}

// ProtectedSource is who said whether a branch is protected.
type ProtectedSource string

const (
	// ProtectedSourceAdmin: a person said so (the branch API). Nothing
	// automatic changes it.
	ProtectedSourceAdmin ProtectedSource = "admin"
	// ProtectedSourceProvider: a code host import listed it.
	ProtectedSourceProvider ProtectedSource = "provider"
	// ProtectedSourceClaim: the signed token of a CI run said so. The branch
	// counts (it adds and reopens findings), but it is no baseline of the CI
	// gate, and its scans close no finding of the repository.
	ProtectedSourceClaim ProtectedSource = "claim"
)

// Valid reports whether the source is one of the known values.
func (s ProtectedSource) Valid() bool {
	return s == ProtectedSourceAdmin || s == ProtectedSourceProvider || s == ProtectedSourceClaim
}

// Replaceable reports whether a default set this way may be replaced by
// the code host's own answer: anything but an administrator's choice. A
// default stored before sources were kept ("") counts as replaceable.
func (s DefaultSource) Replaceable() bool { return s != DefaultSourceAdmin }

// FromHost reports whether the code host named the default branch.
func (s DefaultSource) FromHost() bool {
	return s == DefaultSourceProvider || s == DefaultSourceConnection
}
