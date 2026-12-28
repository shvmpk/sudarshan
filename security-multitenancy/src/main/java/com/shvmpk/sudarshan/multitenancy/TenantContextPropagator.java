package com.shvmpk.sudarshan.multitenancy;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.Executor;

/**
 * Propagates the caller's validated
 * {@link com.shvmpk.sudarshan.core.context.TenantContext} to asynchronous threads and
 * always restores or clears it in {@code finally}.
 */
public final class TenantContextPropagator {

	private TenantContextPropagator() {
	}

	/**
	 * Wraps a {@link Runnable} so it runs under the caller's current tenant context (or
	 * clears any stale tenant on the worker thread if none was set on the caller).
	 * @param task task to wrap
	 * @return context-propagating runnable
	 */
	public static Runnable wrap(Runnable task) {
		Objects.requireNonNull(task, "task must not be null");
		Optional<com.shvmpk.sudarshan.core.context.TenantContext> captured = TenantContextHolder.get();
		return () -> {
			com.shvmpk.sudarshan.core.context.TenantContext previous = TenantContextHolder.get().orElse(null);
			if (captured.isPresent()) {
				TenantContextHolder.bind(captured.get());
			}
			else {
				TenantContextHolder.clear();
			}
			try {
				task.run();
			}
			finally {
				TenantContextHolder.restore(previous);
			}
		};
	}

	/**
	 * Wraps a {@link Callable} with safe tenant propagation and cleanup.
	 * @param task callable to wrap
	 * @param <T> result type
	 * @return context-propagating callable
	 */
	public static <T> Callable<T> wrap(Callable<T> task) {
		Objects.requireNonNull(task, "task must not be null");
		Optional<com.shvmpk.sudarshan.core.context.TenantContext> captured = TenantContextHolder.get();
		return () -> {
			com.shvmpk.sudarshan.core.context.TenantContext previous = TenantContextHolder.get().orElse(null);
			if (captured.isPresent()) {
				TenantContextHolder.bind(captured.get());
			}
			else {
				TenantContextHolder.clear();
			}
			try {
				return task.call();
			}
			finally {
				TenantContextHolder.restore(previous);
			}
		};
	}

	/**
	 * Wraps an {@link Executor} so every submitted command inherits and cleans up tenant
	 * context safely.
	 * @param delegate underlying executor
	 * @return propagating executor
	 */
	public static Executor wrap(Executor delegate) {
		Objects.requireNonNull(delegate, "delegate must not be null");
		return command -> delegate.execute(wrap(command));
	}

}
