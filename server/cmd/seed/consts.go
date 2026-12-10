package main

import tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"

// systemTenantID is the platform system tenant: the seed never writes its
// rows nor picks them as parents.
const systemTenantID = tenantdom.SystemTenantID

// Literals used in several places of the seed.
const (
	seedWord       = "seedfull"
	kBody          = "body"
	kPath          = "path"
	kText          = "text"
	kDate          = "date"
	kEmail         = "email"
	kInteger       = "integer"
	kNumber        = "number"
	kCode          = "code"
	kName          = "name"
	kMFAToken      = "mfa_token"
	kNewPassword   = "new_" + kPassword
	kRefreshToken  = "refresh_token"
	scopeChild     = "child"
	scopeGlobal    = "global"
	scopeTenant    = "tenant"
	colTenantID    = "tenant_id"
	tblTenants     = "tenants"
	tblUsers       = "users"
	tblAssets      = "assets"
	tblFindings    = "findings"
	roleMember     = "member"
	udtInt2        = "int2"
	sqlNull        = "NULL"
	udtUUID        = "uuid"
	udtInt4        = "int4"
	udtInt8        = "int8"
	roleViewer     = "viewer"
	kPassword      = "password"
	kToken         = "token"
	roleAdmin      = "admin"
	kMethod        = "method"
	kInt           = "int"
	varyFKSeq      = "fkseq"
	kTime          = "time"
	kVersion       = "version"
	udtTimestamp   = "timestamp"
	udtTimestamptz = "timestamptz"
	udtBool        = "bool"
	profileFull    = "full"
)
