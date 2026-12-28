package com.shvmpk.sudarshan.multitenancy;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Callable;

import com.shvmpk.sudarshan.core.context.TenantContext;
import com.shvmpk.sudarshan.core.tenant.TenantContextAccessor;

/**
 * Thread-local holder for the validated {@link TenantContext} bound to the current
 * request or async task.
 *
 * <p>
 * Callers must always restore or clear in a {@code finally} block (or use
 * {@link #runWith} / {@link #callWith}) so pooled threads never leak tenant identity
 * across requests.
 * </p>
 */
public final class TenantContextHolder implements TenantContextAccessor {

	private static final ThreadLocal<TenantContext> CURRENT = new ThreadLocal<>();

	/** Shared stateless accessor delegating to the thread-local holder. */
	public static final TenantContextAccessor ACCESSOR = new TenantContextHolder();

	public TenantContextHolder() {
	}

	/**
	 * Returns the currently bound tenant context.
	 * @return optional validated tenant context
	 */
	public static Optional<TenantContext> get() {
		return Optional.ofNullable(CURRENT.get());
	}

	/**
	 * Binds a validated tenant context to the current thread, returning the previously
	 * bound context (or {@code null}) so callers can restore it.
	 * @param context validated tenant context
	 * @return previous tenant context or {@code null}
	 */
	public static TenantContext bind(TenantContext context) {
		Objects.requireNonNull(context, "context must not be null");
		TenantContext previous = CURRENT.get();
		CURRENT.set(context);
		return previous;
	}

	/**
	 * Restores a previously bound context, or clears the thread when {@code previous} is
	 * {@code null}.
	 * @param previous previous context or {@code null}
	 */
	public static void restore(TenantContext previous) {
		if (previous == null) {
			CURRENT.remove();
		}
		else {
			CURRENT.set(previous);
		}
	}

	/**
	 * Clears the tenant context bound to the current thread.
	 */
	public static void clear() {
		CURRENT.remove();
	}

	/**
	 * Executes a runnable with {@code context} bound, restoring the previous context
	 * afterward even on exception.
	 * @param context validated tenant context
	 * @param runnable action to run
	 */
	public static void runWith(TenantContext context, Runnable runnable) {
		Objects.requireNonNull(runnable, "runnable must not be null");
		TenantContext previous = bind(context);
		try {
			runnable.run();
		}
		finally {
			restore(previous);
		}
	}

	/**
	 * Executes a callable with {@code context} bound, restoring the previous context
	 * afterward even on exception.
	 * @param context validated tenant context
	 * @param callable action to run
	 * @param <T> result type
	 * @return callable result
	 * @throws Exception propagated exception
	 */
	public static <T> T callWith(TenantContext context, Callable<T> callable) throws Exception {
		Objects.requireNonNull(callable, "callable must not be null");
		TenantContext previous = bind(context);
		try {
			return callable.call();
		}
		finally {
			restore(previous);
		}
	}

	@Override
	public Optional<TenantContext> current() {
		return get();
	}

}
