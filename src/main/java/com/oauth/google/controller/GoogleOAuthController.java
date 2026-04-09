package com.oauth.google.controller;

import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Encoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/")
public class GoogleOAuthController {

    @GetMapping("public")
    public String hello(){

        return "this is a public message";
    }
    @GetMapping("private")
    public String welcome(OAuth2AuthenticationToken token){
        return "authentcated" +token.getPrincipal().getAttributes().get("email");
    }

}
