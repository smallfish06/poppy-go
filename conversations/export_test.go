package conversations

// SetResponderQueuedHook makes h call fn when a Responder starts waiting for a
// MaxConcurrentResponders slot.
func SetResponderQueuedHook(h *Handler, fn func(convID string)) { h.onResponderQueued = fn }

// CanonicalJSONObject exposes canonicalJSONObject.
var CanonicalJSONObject = canonicalJSONObject
