package com.unicare.permission;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.http.MediaType;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.HandlerMapping;

import java.io.IOException;
import java.util.Arrays;

public class PermissionInterceptor implements HandlerInterceptor {

    private static final Logger log = LoggerFactory.getLogger(PermissionInterceptor.class);

    private final PermissionSource source;
    private final PermissionProperties properties;

    public PermissionInterceptor(PermissionSource source, PermissionProperties properties) {
        this.source = source;
        this.properties = properties;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws IOException {
        // Internal calls have no Gateway marker and are never checked here.
        if (!"true".equals(request.getHeader("X-Via-Gateway"))
                || request.getDispatcherType() != DispatcherType.REQUEST
                || !(handler instanceof HandlerMethod method)) {
            log.debug("permission_skip_non_gateway viaGateway={} dispatcherType={} route={}",
                    request.getHeader("X-Via-Gateway"), request.getDispatcherType(), request.getRequestURI());
            return true;
        }

        RequiresPermission required = AnnotatedElementUtils
                .findMergedAnnotation(method.getMethod(), RequiresPermission.class);
        boolean exempt = AnnotatedElementUtils
                .hasAnnotation(method.getMethod(), NoPermissionRequired.class);

        // A method-level annotation takes precedence over a class-level one.
        if (required == null && !exempt) {
            exempt = AnnotatedElementUtils.hasAnnotation(method.getBeanType(), NoPermissionRequired.class);
            required = AnnotatedElementUtils.findMergedAnnotation(method.getBeanType(), RequiresPermission.class);
        }
        if (exempt || required == null) {
            log.info("permission_allowed_exempt exempt={} hasAnnotation={} method={} route={}",
                    exempt, required != null, request.getMethod(),
                    request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE));
            return true;
        }

        String roleId = request.getHeader("X-Role-Id");
        if (properties.allowSuperAdminBypass()
                && properties.superAdminRoleId() != null
                && properties.superAdminRoleId().equals(roleId)) {
            log.info("permission_allowed_superadmin userId={} roleId={} modules={} action={} route={}",
                    request.getHeader("X-User-Id"), roleId,
                    String.join(",", required.modules()), required.action(),
                    request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE));
            return true;
        }

        String userId = request.getHeader("X-User-Id");
        String locationId = resolveLocationId(request);
        String allowedLocations = request.getHeader("X-Allowed-Hospital-Ids");
        String reason = evaluate(required, userId, locationId, allowedLocations);
        if (reason == null) {
            log.info("permission_allowed userId={} roleId={} locationId={} modules={} action={} route={}",
                    userId, roleId, locationId,
                    String.join(",", required.modules()), required.action(),
                    request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE));
            return true;
        }

        log.warn("permission_denied userId={} locationId={} modules={} action={} method={} route={} "
                        + "reason={} correlationId={} mode={}",
                userId, locationId,
                required == null ? "" : String.join(",", required.modules()),
                required == null ? "" : required.action(),
                request.getMethod(),
                request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE),
                reason, request.getHeader("X-Correlation-Id"), properties.enforcementMode());

        if (properties.enforcementMode() == EnforcementMode.LOG_ONLY) {
            return true;
        }
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        String message = buildMessage(reason, required);
        response.getWriter().write("{\"success\":false,\"status\":403,\"error\":\"FORBIDDEN\",\"reason\":\""
                + escapeJson(reason) + "\",\"message\":\"" + escapeJson(message) + "\"}");
        return false;
    }

    private String buildMessage(String reason, RequiresPermission required) {
        return switch (reason) {
            case "NOT_GRANTED_OR_DISABLED" -> {
                String modules = required != null ? String.join(", ", required.modules()) : "";
                String action = required != null && required.action() != null ? required.action().name() : "";
                yield "You do not have " + action + " permission for module(s)/submodule(s): " + modules + ".";
            }
            case "MISSING_ANNOTATION" -> "Permission configuration is missing for this endpoint.";
            case "MISSING_USER" -> "User identity is missing from the request.";
            case "MISSING_LOCATION" -> "Location or hospital identifier is missing from the request.";
            case "LOCATION_NOT_ALLOWED" -> "You do not have access to the requested location.";
            case "LOOKUP_FAILED" -> "Unable to verify permissions at this time.";
            default -> "Access denied.";
        };
    }

    private String escapeJson(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private String resolveLocationId(HttpServletRequest request) {
        String configured = request.getHeader(properties.locationHeader());
        if (configured != null && !configured.isBlank() && !"null".equalsIgnoreCase(configured)) {
            return configured.trim();
        }
        String hospitalId = request.getHeader("X-Hospital-Id");
        if (hospitalId != null && !hospitalId.isBlank() && !"null".equalsIgnoreCase(hospitalId)) {
            return hospitalId.trim();
        }
        return null;
    }

    private String evaluate(RequiresPermission required, String userId, String locationId, String allowedLocations) {
        if (required == null) return "MISSING_ANNOTATION";
        if (userId == null || userId.isBlank() || "null".equalsIgnoreCase(userId)) return "MISSING_USER";
        if (locationId == null || locationId.isBlank() || "null".equalsIgnoreCase(locationId)) return "MISSING_LOCATION";
        if (!isLocationAllowed(locationId, allowedLocations)) return "LOCATION_NOT_ALLOWED";
        try {
            AccessSnapshot snapshot = source.load(userId, locationId);
            return snapshot.allows(required.modules(), required.action()) ? null : "NOT_GRANTED_OR_DISABLED";
        } catch (RuntimeException e) {
            log.error("permission_lookup_failed type={}", e.getClass().getName());
            return "LOOKUP_FAILED";
        }
    }

    private boolean isLocationAllowed(String locationId, String allowedLocations) {
        if (allowedLocations == null || allowedLocations.isBlank()) {
            return true; // Skip check when gateway did not supply allowed list
        }
        String cleaned = allowedLocations.replace("[", "").replace("]", "").trim();
        if (cleaned.isEmpty()) {
            return true;
        }
        return Arrays.stream(cleaned.split(","))
                .map(String::trim)
                .anyMatch(locationId::equals);
    }
}
