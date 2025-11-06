package com.example.HdfcLife.Capstone2.Logic.apiGateway.jwt;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.function.Function;

/**
 * A utility class for handling JWT (JSON Web Token) operations.
 * This includes parsing, validating, and extracting information from tokens.
 *
 * This class MUST be a mirror of the JwtUtil used in the authentication service
 * that originally created the tokens.
 */
@Component
public class JwtUtil {

    private final SecretKey secretKey;

    /**
     * Constructs the JwtUtil and initializes the secret key.
     * The secret key is injected from the application.yml properties.
     *
     * @param secretString The secret string from the configuration file.
     */
    public JwtUtil(@Value("${jwt.secret}") String secretString) {
        // Creates a secure SecretKey object from the string, suitable for HMAC-SHA algorithms.
        this.secretKey = Keys.hmacShaKeyFor(secretString.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Validates a JWT token.
     * This method is the primary security check. It verifies that the token has not been tampered with
     * and has not expired. If validation fails, it will throw an exception.
     *
     * @param token The JWT token string.
     */
    // Replace in JwtUtil.java

    public void validateToken(final String token) {
        Jwts.parser()
                .setSigningKey(secretKey)
                .parseClaimsJws(token);
    }

    public Claims extractAllClaims(String token) {
        return Jwts.parser()
                .setSigningKey(secretKey)
                .parseClaimsJws(token)
                .getBody();
    }

    /**
     * A generic method to extract a single claim from a token.
     *
     * @param token The JWT token string.
     * @param claimsResolver A function to extract a specific claim from the Claims object.
     * @return The value of the requested claim.
     */
    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    /**
     * Extracts the expiration date from the token.
     *
     * @param token The JWT token string.
     * @return The expiration date.
     */
    public Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    /**
     * Checks if the token has expired.
     *
     * @param token The JWT token string.
     * @return true if the token's expiration date is before the current time, false otherwise.
     */
    public Boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

}