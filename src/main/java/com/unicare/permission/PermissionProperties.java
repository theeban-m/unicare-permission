package com.unicare.permission;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import org.springframework.boot.context.properties.bind.DefaultValue;

@ConfigurationProperties(prefix = "permission")
public record PermissionProperties(
        @DefaultValue("LOG_ONLY") EnforcementMode enforcementMode,
        @DefaultValue("X-Hospital-Id") String locationHeader,
        @DefaultValue("30") long l1TtlSeconds,
        @DefaultValue("10000") long l1MaxSize,
        @DefaultValue("300") long l2TtlSeconds,
        @DefaultValue("perm:v1:") String keyPrefix,
        @DefaultValue("1") String superAdminRoleId,
        @DefaultValue("true") boolean allowSuperAdminBypass
) {
    @ConstructorBinding
    public PermissionProperties {
    }

    public PermissionProperties(EnforcementMode enforcementMode) {
        this(enforcementMode, "X-Hospital-Id", 30, 10_000, 300, "perm:v1:", "1", true);
    }
}
