package com.oauth.google.service;

import io.jsonwebtoken.Header;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

@Slf4j
@Component
@RequiredArgsConstructor
public class OAuth2SuccessHandler implements AuthenticationSuccessHandler {

    private final JwtService jwtService;

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request,
                                        HttpServletResponse response,
                                        Authentication authentication) throws IOException {

        OAuth2AuthenticationToken token = (OAuth2AuthenticationToken) authentication;

        String email = token.getPrincipal().getAttribute("email");

        String jwt = jwtService.generateToken(email);

        response.setContentType("application/json");
//        response.getWriter().write("{\"token\":\"" + jwt + "\"}");

        ResponseCookie cookie=ResponseCookie.from("jwt",jwt)
                        .httpOnly(true)
                .httpOnly(true)
                .secure(false)
                .path("/")
                .maxAge(60 * 60)
                .sameSite("Lax")
                .build();
        log.info("setting cookie : {}",cookie.toString());
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
        log.info("redirecting ti private link");
        response.sendRedirect("http://localhost:8080/api/v1/private");
    }
}
