package com.example.b2b;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class B2bApplication {
    public static void main(String[] args) {
        SpringApplication.run(B2bApplication.class, args);
    }
}
