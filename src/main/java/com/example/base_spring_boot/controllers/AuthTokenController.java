package com.example.base_spring_boot.controllers;

import com.example.base_spring_boot.models.dtos.req.TokenRefreshRequest;
import com.example.base_spring_boot.models.dtos.res.TokenRefreshResponse;
import com.example.base_spring_boot.models.dtos.wrapper.DataRes;
import com.example.base_spring_boot.models.entities.User;
import com.example.base_spring_boot.models.services.RefreshTokenService;
import com.example.base_spring_boot.models.repositories.IUserRepository;
import com.example.base_spring_boot.security.jwt.JwtUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthTokenController {

    private final RefreshTokenService refreshTokenService;
    private final IUserRepository userRepository;
    private final JwtUtils jwtUtils;

    @PostMapping("/refresh-token")
    public ResponseEntity<?> refreshToken(@RequestBody TokenRefreshRequest request) {
        String requestRefreshToken = request.getRefreshToken();
        var tokenOpt = refreshTokenService.findByToken(requestRefreshToken);
        if (tokenOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(
                    DataRes.builder()
                            .status(HttpStatus.BAD_REQUEST)
                            .code(400)
                            .data("Refresh token is not in database!")
                            .build()
            );
        }
        var refreshToken = refreshTokenService.verifyExpiration(tokenOpt.get());
        String newAccessToken = jwtUtils.generateToken(refreshToken.getUser().getUsername());
        TokenRefreshResponse res = new TokenRefreshResponse(newAccessToken, refreshToken.getToken());
        return ResponseEntity.ok(
                DataRes.builder()
                        .status(HttpStatus.OK)
                        .code(200)
                        .data(res)
                        .build()
        );
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || authentication.getName() == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(
                    DataRes.builder()
                            .status(HttpStatus.UNAUTHORIZED)
                            .code(401)
                            .data("User not authenticated")
                            .build()
            );
        }
        String username = authentication.getName();
        User user = userRepository.findByUsername(username).orElseThrow(() -> new RuntimeException("User not found"));
        refreshTokenService.deleteByUserId(user.getId());
        return ResponseEntity.ok(
                DataRes.builder()
                        .status(HttpStatus.OK)
                        .code(200)
                        .data("Log out successful")
                        .build()
        );
    }
}