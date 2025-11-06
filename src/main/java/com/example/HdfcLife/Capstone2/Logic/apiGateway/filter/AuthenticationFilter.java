package com.example.HdfcLife.Capstone2.Logic.apiGateway.filter;
import com.example.HdfcLife.Capstone2.Logic.apiGateway.jwt.JwtUtil;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import reactor.core.publisher.Mono;

/**
 * A custom Spring Cloud Gateway filter for authenticating requests using JWT.
 * This filter is applied to all routes that require authentication.
 */
@Component
public class AuthenticationFilter extends AbstractGatewayFilterFactory<AuthenticationFilter.Config> {

    @Autowired
    private RouterValidator validator;

    @Autowired
    private JwtUtil jwtUtil; // Your JWT utility class from Capstone I

    public AuthenticationFilter() {
        super(Config.class);
    }

    @Override
    public GatewayFilter apply(Config config) {
        return ((exchange, chain) -> {
            // Use the validator to check if the current request is for a secured endpoint.
            if (validator.isSecured.test(exchange.getRequest())) {

                // 1. Check if the Authorization header is present.
                if (!exchange.getRequest().getHeaders().containsKey(HttpHeaders.AUTHORIZATION)) {
                    return this.onError(exchange, "Authorization header is missing", HttpStatus.UNAUTHORIZED);
                }

                // 2. Get the header and check if it's a Bearer token.
                String authHeader = exchange.getRequest().getHeaders().get(HttpHeaders.AUTHORIZATION).get(0);
                if (authHeader == null || !authHeader.startsWith("Bearer ")) {
                    return this.onError(exchange, "Authorization header is invalid", HttpStatus.UNAUTHORIZED);
                }

                // 3. Extract the token from the header.
                String token = authHeader.substring(7);

                try {
                    // 4. Validate the token using your JwtUtil.
                    // This will check the signature and expiration.
                    jwtUtil.validateToken(token);

                } catch (Exception e) {
                    // If validation fails, return an error.
                    System.out.println("Invalid token access...!");
                    return this.onError(exchange, "Authorization header is invalid or expired", HttpStatus.UNAUTHORIZED);
                }
            }

            // If the route is public or the token is valid, pass the request down the filter chain.
            return chain.filter(exchange);
        });
    }

    /**
     * A helper method to create and send a custom error response.
     *
     * @param exchange The current server exchange.
     * @param err The error message (for logging/debugging).
     * @param httpStatus The HTTP status to return.
     * @return A Mono<Void> that terminates the request-response cycle.
     */
    private Mono<Void> onError(ServerWebExchange exchange, String err, HttpStatus httpStatus) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(httpStatus);
        // You could also write the error message to the response body if needed.
        return response.setComplete();
    }

    /**
     * An empty configuration class. Required by the AbstractGatewayFilterFactory.
     */
    public static class Config {
        // You can add configuration properties here if your filter needs them.
    }
}