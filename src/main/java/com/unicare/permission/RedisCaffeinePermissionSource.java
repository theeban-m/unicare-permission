package com.unicare.permission;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Two-level (L1 Caffeine + L2 Redis) {@link PermissionSource} for location-scoped
 * {@link AccessSnapshot} lookups.
 */
public class RedisCaffeinePermissionSource implements PermissionSource {

    private static final Logger log = LoggerFactory.getLogger(RedisCaffeinePermissionSource.class);
    private static final AccessSnapshot EMPTY_SNAPSHOT = new AccessSnapshot(Set.of(), Map.of());

    private final Cache<String, AccessSnapshot> l1Cache;
    private final StringRedisTemplate redisTemplate;
    private final ObjectMapper objectMapper;
    private final PermissionProperties properties;
    private final RemotePermissionLoader remoteLoader;

    public RedisCaffeinePermissionSource(
            StringRedisTemplate redisTemplate,
            ObjectMapper objectMapper,
            PermissionProperties properties,
            RemotePermissionLoader remoteLoader) {
        this.redisTemplate = redisTemplate;
        this.objectMapper = objectMapper;
        this.properties = properties;
        this.remoteLoader = remoteLoader;
        this.l1Cache = Caffeine.newBuilder()
                .maximumSize(properties.l1MaxSize())
                .expireAfterWrite(properties.l1TtlSeconds(), TimeUnit.SECONDS)
                .build();
    }

    @Override
    public AccessSnapshot load(String userId, String locationId) {
        String key = cacheKey(userId, locationId);
        AccessSnapshot cached = l1Cache.getIfPresent(key);
        if (cached != null) {
            log.info("permission_cache_l1_hit key={} enabledModules={}", key, cached.enabledModules());
            return cached;
        }

        String json = redisTemplate.opsForValue().get(key);
        if (json != null && !json.isBlank()) {
            AccessSnapshot fromRedis = deserialize(json, key);
            if (fromRedis != null) {
                l1Cache.put(key, fromRedis);
                log.info("permission_cache_l2_hit key={} enabledModules={}", key, fromRedis.enabledModules());
                return fromRedis;
            }
        }

        if (remoteLoader != null) {
            Optional<AccessSnapshot> loaded = remoteLoader.load(userId, locationId);
            if (loaded.isPresent()) {
                AccessSnapshot snapshot = loaded.get();
                put(userId, locationId, snapshot);
                log.info("permission_remote_loaded key={} enabledModules={} permissions={}",
                        key, snapshot.enabledModules(), snapshot.permissions());
                return snapshot;
            }
        }

        // Fail closed when no snapshot is present in L1, L2, or remote loader.
        log.warn("permission_snapshot_missing_empty key={} hasRemoteLoader={}", key, remoteLoader != null);
        return EMPTY_SNAPSHOT;
    }

    public void put(String userId, String locationId, AccessSnapshot snapshot) {
        String key = cacheKey(userId, locationId);
        l1Cache.put(key, snapshot);
        try {
            String json = objectMapper.writeValueAsString(snapshot);
            redisTemplate.opsForValue().set(key, json, Duration.ofSeconds(properties.l2TtlSeconds()));
        } catch (JsonProcessingException e) {
            log.warn("permission_cache_serialize_failed key={} error={}", key, e.getMessage());
        }
    }

    public void evict(String userId, String locationId) {
        String key = cacheKey(userId, locationId);
        l1Cache.invalidate(key);
        redisTemplate.delete(key);
    }

    /**
     * Evicts all local L1 cache entries for {@code userId} across all locations, or all entries
     * when {@code "*"} is passed.
     */
    public void evictLocal(String userId) {
        if (userId == null || userId.isBlank() || "*".equals(userId.trim())) {
            l1Cache.invalidateAll();
            log.info("permission_cache_l1_evicted_all");
            return;
        }
        String prefix = properties.keyPrefix() + userId.trim() + ":";
        int removed = 0;
        for (String key : l1Cache.asMap().keySet()) {
            if (key.startsWith(prefix) && l1Cache.asMap().remove(key) != null) {
                removed++;
            }
        }
        log.info("permission_cache_l1_evicted userId={} prefix={} removedCount={}",
                userId.trim(), prefix, removed);
    }

    /**
     * Redis Pub/Sub channel used to broadcast L1 cache invalidations across services.
     */
    public String invalidationChannel() {
        return properties.keyPrefix() + "invalidate";
    }

    public String cacheKey(String userId, String locationId) {
        return properties.keyPrefix() + userId + ":" + locationId;
    }

    private AccessSnapshot deserialize(String json, String key) {
        try {
            return objectMapper.readValue(json, AccessSnapshot.class);
        } catch (JsonProcessingException e) {
            log.warn("permission_cache_deserialize_failed key={} error={}", key, e.getMessage());
            return null;
        }
    }
}
