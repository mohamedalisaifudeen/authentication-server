package com.example.authentication.controller;

import com.example.authentication.LoginRequest;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.neo4j.Neo4jProperties;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/auth")
public class Login {

    @Autowired
    private AuthenticationManager authenticationManager;
@Autowired
    private JWKSource<SecurityContext> jwkSource;
private NimbusJwtEncoder encoder;

@PostConstruct
public void init(){
    this.encoder=new NimbusJwtEncoder(jwkSource);
}

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequest request){
        try{
            Authentication authentication=authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
            );
//            System.out.println("Authentication successful for user: " + authentication.getName());
//

//
            List<String> roles=authentication.getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .collect(Collectors.toList());
            Instant now=Instant.now();

            JwtClaimsSet claims=JwtClaimsSet.builder()
                    .issuer("http://localhost:8081")
                    .subject(authentication.getName())
                    .audience(List.of("epic-sl"))
                    .issuedAt(now)
                    .expiresAt(now.plusSeconds(3600))
                    .claim("roles", roles)
                    .build();

            JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).build();
            Jwt jwt=encoder.encode(JwtEncoderParameters.from(header, claims));

            Map<String,Object> response=new HashMap<>();
            response.put("access_token", jwt.getTokenValue());
            response.put("token_type", "Bearer");
            response.put("expires_in", 3600);
            response.put("roles", roles);

            return ResponseEntity.ok(response);

//            JWKSet jwkSet=(JWKSet) jwkSource.get(new JWKSelector(new JWKMatcher.Builder().build()), null);
//            RSAKey rsaKey=(RSAKey) jwkSet.getKeys().get(0);
//
//            NimbusJwtEncoder encoder=new NimbusJwtEncoder(jwkSource);


        }catch (AuthenticationException e){
            return ResponseEntity.status(401).body("Invalid username or password");
        }
    }
}