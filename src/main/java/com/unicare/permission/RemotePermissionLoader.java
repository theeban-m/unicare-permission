package com.unicare.permission;

import java.util.Optional;

/**
 * Optional fallback loader invoked when neither L1 (Caffeine) nor L2 (Redis)
 * holds an {@link AccessSnapshot} for the requested user and location.
 */
@FunctionalInterface
public interface RemotePermissionLoader {
    Optional<AccessSnapshot> load(String userId, String locationId);
}
