package com.example.spring_security.dto;

import lombok.*;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor

public class LoginResponse {
    private String token;
    private String tokenType = "Bearer";
}

