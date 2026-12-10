package com.example.b2b.config;

import com.example.b2b.crypto.SessionKeyInterceptor;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebConfig implements WebMvcConfigurer {

    private final SessionKeyInterceptor sessionKeyInterceptor;

    public WebConfig(SessionKeyInterceptor sessionKeyInterceptor) {
        this.sessionKeyInterceptor = sessionKeyInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(sessionKeyInterceptor).addPathPatterns("/api/**");
    }
}
