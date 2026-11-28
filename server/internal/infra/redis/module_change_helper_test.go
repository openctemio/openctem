package redis

import (
	redislib "github.com/redis/go-redis/v9"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// newModuleChangeBus builds the module bus on a raw client (tests only).
func newModuleChangeBus(rc redislib.UniversalClient, local CacheInvalidator, log *logger.Logger) *ModuleChangeBus {
	return newCacheInvalidationBus(rc, ModuleChangeChannel, local, log)
}
