package com.unicare.permission;

import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

public record AccessSnapshot(Set<String> enabledModules,
                             Map<String, Set<PermissionAction>> permissions) {

    private static final Pattern NON_ALPHANUMERIC = Pattern.compile("[^A-Za-z0-9]+");
    private static final Pattern EDGE_UNDERSCORES = Pattern.compile("^_+|_+$");

    public boolean allows(String[] modules, PermissionAction action) {
        if (modules == null || action == null) {
            return false;
        }
        for (String module : modules) {
            if (isAllowed(module, action) || isAllowed(normalizeKey(module), action)) {
                return true;
            }
        }
        return false;
    }

    private boolean isAllowed(String moduleKey, PermissionAction action) {
        if (moduleKey == null) {
            return false;
        }
        return enabledModules.contains(moduleKey)
                && permissions.getOrDefault(moduleKey, Set.of()).contains(action);
    }

    private static String normalizeKey(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            return null;
        }
        String replaced = NON_ALPHANUMERIC.matcher(rawName.trim()).replaceAll("_");
        String normalized = EDGE_UNDERSCORES.matcher(replaced).replaceAll("").toUpperCase(Locale.ROOT);
        return normalized.isEmpty() ? null : normalized;
    }
}