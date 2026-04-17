package com.example.authentication.Config;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.HashSet;

import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;


public class PasswordGrantAuthenticationConverter implements AuthenticationConverter {
    public Authentication convert(HttpServletRequest request){
        String grantType=request.getParameter(OAuth2ParameterNames.GRANT_TYPE);
        if(!"password".equals(grantType)){
            return null;
        }
        String username=request.getParameter(OAuth2ParameterNames.USERNAME);
        String password=request.getParameter(OAuth2ParameterNames.PASSWORD);
        String scope=request.getParameter(OAuth2ParameterNames.SCOPE);

        Set<String> scopes=new HashSet<>();

        if(StringUtils.hasText(scope)){
            scopes=new HashSet<>(Arrays.asList(scope.split(" ")));
        }

        Authentication clientPrincipal= SecurityContextHolder.getContext().getAuthentication();

        Map<String,Object> additionalParameters=request.getParameterMap()
                .entrySet().stream()
                .filter(e-> !e.getKey().equals(OAuth2ParameterNames.GRANT_TYPE) &&
                        !e.getKey().equals(OAuth2ParameterNames.USERNAME) &&
                        !e.getKey().equals(OAuth2ParameterNames.PASSWORD) &&
                        !e.getKey().equals(OAuth2ParameterNames.SCOPE))
                .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue()[0]));
        return new PasswordGrantAuthenticationToken(username,password,scopes,clientPrincipal,additionalParameters);

    }
}
