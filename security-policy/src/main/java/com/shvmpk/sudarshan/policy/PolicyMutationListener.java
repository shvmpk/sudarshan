package com.shvmpk.sudarshan.policy;

/**
 * Listener notified after policy lifecycle mutations so caches and external subscribers
 * invalidate stale authorization decisions.
 */
@FunctionalInterface
public interface PolicyMutationListener {

	/**
	 * Invoked after a policy mutation completes.
	 * @param event immutable mutation event
	 */
	void onMutation(PolicyMutationEvent event);

}
