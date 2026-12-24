package com.unicare.permission;

@FunctionalInterface
public interface PermissionSource {
    AccessSnapshot load(String userId, String locationId);
}