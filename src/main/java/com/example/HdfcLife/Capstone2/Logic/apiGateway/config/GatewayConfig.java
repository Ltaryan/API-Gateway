package com.example.HdfcLife.Capstone2.Logic.apiGateway.config;

import com.example.HdfcLife.Capstone2.Logic.apiGateway.filter.AuthenticationFilter;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Programmatic configuration for Spring Cloud Gateway routes.
 *
 * This class defines the routing rules using a Java-based DSL.
 * It uses service discovery (Eureka) to locate downstream services.
 */
@Configuration
public class GatewayConfig {

    @Autowired
    private AuthenticationFilter authenticationFilter; // Your factory bean is injected here

    @Bean
    public RouteLocator customRouteLocator(RouteLocatorBuilder builder) {
        return builder.routes()
                // --- Route to the Login Service (Capstone 1) ---
                // This route is public and does not have the authentication filter applied.
                .route("login-service", r -> r.path("/api/auth/**")
                        .uri("lb://LOGIN-SERVICE")) // "lb" means use Eureka to find "LOGIN-SERVICE"

                // --- Route to the Partner Service ---
                // This route is protected. We get the filter instance by calling .apply()
                .route("partner-service", r -> r.path("/api/partners/**")
                        .filters(f -> f.filter(authenticationFilter.apply(new AuthenticationFilter.Config())))
                        .uri("lb://PARTNER-SERVICE"))

                // --- Route to the Config Service ---
                // This route is also protected.
                .route("config-service", r -> r.path("/api/partners/{partnerId}/configs/**", "/api/internal/configs/**")
                        .filters(f -> f.filter(authenticationFilter.apply(new AuthenticationFilter.Config())))
                        .uri("lb://CONFIG-SERVICE"))

                // --- Route to the Ingestion Service ---
                // This route is also protected.
                .route("ingestion-service", r -> r.path("/api/partners/{partnerId}/configs/{configId}/loader-data/**", "/api/imports/**")
                        .filters(f -> f.filter(authenticationFilter.apply(new AuthenticationFilter.Config())))
                        .uri("lb://INGESTION-SERVICE"))

                .build();
    }
}