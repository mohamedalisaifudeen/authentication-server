package com.example.authentication.Config;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

public class PasswordGrantAuthenticationProvider implements AuthenticationProvider {
    private final AuthenticationManager authenticationManager;
    private final OAuth2AuthorizationService authorizationService;
    private final OAuth2TokenGenerator<?> tokenGenerator;

    public PasswordGrantAuthenticationProvider(
            AuthenticationManager authenticationManager,
                                               OAuth2AuthorizationService authorizationService,
                                               OAuth2TokenGenerator<?> tokenGenerator){
        this.authenticationManager=authenticationManager;
        this.authorizationService=authorizationService;
        this.tokenGenerator=tokenGenerator;
    }

    public Authentication authenticate(Authentication authentication)throws AuthenticationException {
        PasswordGrantAuthenticationToken passwordAuthentication=(PasswordGrantAuthenticationToken) authentication;
        OAuth2ClientAuthenticationToken clientPrincipal=(OAuth2ClientAuthenticationToken) passwordAuthentication.getPrincipal();
        RegisteredClient registeredClient=clientPrincipal.getRegisteredClient();

        Authentication userAuthentication=authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(passwordAuthentication.getUsername(),passwordAuthentication.getPassword())
        );

        Set<String> scopes=passwordAuthentication.getScopes().isEmpty() ? registeredClient.getScopes() : passwordAuthentication.getScopes();

        List<String> roles=userAuthentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toList());

        DefaultOAuth2TokenContext tokenContext=DefaultOAuth2TokenContext.builder()
                .registeredClient(registeredClient)
                .principal(userAuthentication)
                .authorizationServerContext(AuthorizationServerContextHolder.getContext())
                .tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .authorizedScopes(scopes)
                .authorizationGrantType(AuthorizationGrantType.PASSWORD)
                .authorizationGrant(passwordAuthentication)
                .build();
        OAuth2Token generatedToken=tokenGenerator.generate(tokenContext);
        if(generatedToken==null){
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.SERVER_ERROR);
        }
        OAuth2AccessToken accessToken=new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER,
                generatedToken.getTokenValue(),
                generatedToken.getIssuedAt(),
                generatedToken.getExpiresAt(),
                scopes
        );

        OAuth2Authorization authorization=OAuth2Authorization
                .withRegisteredClient(registeredClient)
                .principalName(userAuthentication.getName())
                .authorizationGrantType(AuthorizationGrantType.PASSWORD)
                .accessToken(accessToken)
                .authorizedScopes(scopes)
                .attribute("roles", roles)
                .build();
        authorizationService.save(authorization);
        return new OAuth2AccessTokenAuthenticationToken(
                registeredClient,
                clientPrincipal,
                accessToken
        );
    }

    public boolean supports(Class<?> authentication){
        return PasswordGrantAuthenticationToken.class.isAssignableFrom(authentication);
    }

}
