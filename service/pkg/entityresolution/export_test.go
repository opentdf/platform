package entityresolution

// Test-only hooks so tests can register fixed names and still pass with -count=N.
var (
	UnregisterProviderForTest         = unregisterProvider
	UnregisterStrategyBackendForTest  = unregisterStrategyBackend
	UnregisterChainTransformerForTest = unregisterChainTransformer
)
