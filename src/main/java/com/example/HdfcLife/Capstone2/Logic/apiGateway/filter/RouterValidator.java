package com.example.HdfcLife.Capstone2.Logic.apiGateway.filter;

import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import java.util.List;
import java.util.function.Predicate;

/**
 * A utility class to determine if a given request is to a public endpoint
 * or if it needs to be validated for security.
 */
@Component
public class RouterValidator {

    /**
     * A list of all API endpoints that are considered public and do not require
     * authentication. This includes login, registration, and potentially health checks
     * if they are exposed publicly.
     */
    public static final List<String> openApiEndpoints = List.of(
            "/api/auth/login",
            "/api/auth/register" // Add other public endpoints like "/api/auth/refresh-token" if you have them
            // Note: Swagger URLs should be handled by the SecurityConfig if exposed.
    );

    /**
     * A Predicate that evaluates to true if the request URI is for a secured endpoint.
     * It checks if the request path does NOT match any of the predefined public endpoints.
     */
    public Predicate<ServerHttpRequest> isSecured =
            request -> openApiEndpoints
                    .stream()
                    .noneMatch(uri -> request.getURI().getPath().contains(uri));
}
