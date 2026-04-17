package com.example.authentication.Config;

import org.springframework.boot.autoconfigure.pulsar.PulsarProperties;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;

import java.util.Map;
import java.util.Set;

public class PasswordGrantAuthenticationToken extends OAuth2AuthorizationGrantAuthenticationToken {
    private final String username;
    private String password;
    private final Set<String> scopes;

    public PasswordGrantAuthenticationToken(String username, String password, Set<String> scopes, Authentication clientPrincipal, Map<String,Object> additionalParameters) {
        super(AuthorizationGrantType.PASSWORD, clientPrincipal,additionalParameters);
        this.username = username;
        this.password = password;
        this.scopes = scopes;
    }
    public String getPassword() {
        return password;
    }

    public String getUsername() {
        return username;
    }
    public Set<String> getScopes() {
        return scopes;
    }

}
