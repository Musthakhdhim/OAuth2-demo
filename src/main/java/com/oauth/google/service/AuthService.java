package com.oauth.google.service;

import com.oauth.google.entity.ProviderType;
import com.oauth.google.entity.User;
import com.oauth.google.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;

@Service
@Slf4j
@RequiredArgsConstructor
public class AuthService extends DefaultOAuth2UserService {

    private final UserRepository userRepository;

    public OAuth2User loadUser(OAuth2UserRequest request) throws OAuth2AuthenticationException{
        log.info("inside the oauth2user service");
        OAuth2User oAuth2User=super.loadUser(request);

        String email=oAuth2User.getAttribute("email");
        String username=oAuth2User.getAttribute("name");

        userRepository.findByEmail(email)
                .orElseGet(()->{
                    User newUser=User.builder()
                            .username(username)
                            .email(email)
                            .providerType(ProviderType.GOOGLE)
                            .build();

                    return userRepository.save(newUser);
                });

        return oAuth2User;

    }
}
