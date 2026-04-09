package com.oauth.google.config;

import com.oauth.google.service.AuthService;
import com.oauth.google.service.OAuth2SuccessHandler;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.IpAddressMatcher;


@Slf4j
@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class WebSecurityConfig {

    private final AuthService oAuth2UserService;
    private final OAuth2SuccessHandler successHandler;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        return http
                .csrf(csrf -> csrf.disable())
                .headers(headers -> headers
                        .frameOptions(frame -> frame
                                .deny()
                        )
                )
                .authorizeHttpRequests(request -> request

                        .requestMatchers("/api/v1/public").permitAll()

                        .requestMatchers("/api/v1/private/**")
                        .access((authentication, context) -> {
                            log.info("Client IP: " + context.getRequest().getRemoteAddr());
                            String ip = context.getRequest().getHeader("X-Forwarded-For");
                            if (ip == null) {
                                ip = context.getRequest().getRemoteAddr();
                            }

                            IpAddressMatcher matcher1 = new IpAddressMatcher("103.78.16.171");
                            IpAddressMatcher matcher2 = new IpAddressMatcher("192.168.1.0/24");

                            IpAddressMatcher matcher3 = new IpAddressMatcher("127.0.0.1");
                            IpAddressMatcher matcher4 = new IpAddressMatcher("::1");

                            boolean allowed = matcher1.matches(context.getRequest())
                                    || matcher2.matches(context.getRequest())
                                    || matcher3.matches(context.getRequest())
                                    || matcher4.matches(context.getRequest());

                            return new AuthorizationDecision(allowed);
                        })

                        .anyRequest().authenticated()
                )

                .oauth2Login(oauth -> oauth
                        .userInfoEndpoint(user -> user.userService(oAuth2UserService))
                        .successHandler(successHandler)
                )

                .build();
    }
}

//@Configuration
//@EnableWebSecurity
//@RequiredArgsConstructor
//public class WebSecurityConfig {
//
//    @Bean
//    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception{
//        return http
//                .authorizeHttpRequests(request->
//                        request.requestMatchers("/**/public").permitAll()
//                                .anyRequest().authenticated())
//                .oauth2Login(Customizer.withDefaults())
//                .build();
//    }
//}
