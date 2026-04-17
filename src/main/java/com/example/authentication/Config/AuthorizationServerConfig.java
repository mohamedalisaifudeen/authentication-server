package com.example.authentication.Config;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class AuthorizationServerConfig {
    @Autowired
    private AuthenticationManager authenticationManager;
    @Autowired
    private OAuth2AuthorizationService authorizationService;

    @Autowired
    private OAuth2TokenGenerator<?> tokenGenerator;


    @Bean
    @Order(1)
    public SecurityFilterChain authServerFilterChain(HttpSecurity http) throws  Exception{
        OAuth2AuthorizationServerConfiguration.applyDefaultSecurity(http);
        http
                .csrf(csrf -> csrf.disable())
//                .securityMatcher("/oauth2/**", "/.well-known/**")
                .getConfigurer(OAuth2AuthorizationServerConfigurer.class)
                .tokenEndpoint(token -> token
                        .accessTokenRequestConverter(new PasswordGrantAuthenticationConverter())
                        .authenticationProvider(new PasswordGrantAuthenticationProvider(
                                authenticationManager,
                                // these beans are auto-configured by Spring Authorization Server
                                authorizationService,
                                tokenGenerator
                        ))
                )
                .oidc(Customizer.withDefaults());
        http.oauth2ResourceServer(oauth2->oauth2.jwt(Customizer.withDefaults()));
        return http.build();
    }


}
