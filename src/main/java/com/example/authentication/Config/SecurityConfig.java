package com.example.authentication.Config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
    @Bean
    @Order(2)
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception{
        http
                .csrf(csrf-> csrf.disable())
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )

                .authorizeHttpRequests(auth-> auth
                        .requestMatchers("/auth/**","/oauth2/**","/.well-known/**",                    "/oauth2/jwks",                          // ← add this
                                "/.well-known/openid-configuration",     // ← add this
                                "/.well-known/oauth-authorization-server").permitAll()
                        .anyRequest().authenticated()

                )
//                .formLogin(Customizer.withDefaults())
        ;
        return http.build();
    }
}
