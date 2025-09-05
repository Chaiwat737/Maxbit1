package com.mabit;


import com.mabit.controller.AuthController;
import com.mabit.entity.Role;
import com.mabit.entity.User;
import com.mabit.repository.UserRepository;
import com.mabit.service.JwtTokenService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.*;

public class AuthControllerTokenTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private AuthenticationManager authenticationManager;

    @Mock
    private JwtTokenService jwtTokenService;

    @InjectMocks
    private AuthController authController;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
    }

    @Test
    void testLogin_ReturnsToken() {
        // เตรียมข้อมูล user
        User user = new User();
        user.setUsername("user1");
        Role role = new Role();
        role.setName("ROLE_USER");
        user.setRoles(Set.of(role));

        // mock repository และ service
        when(userRepository.findByUsername("user1")).thenReturn(java.util.Optional.of(user));
        when(authenticationManager.authenticate(any(UsernamePasswordAuthenticationToken.class)))
                .thenReturn(new UsernamePasswordAuthenticationToken("user1", "password"));
        when(jwtTokenService.generateToken("user1", List.of("ROLE_USER"))).thenReturn("dummy-jwt-token");

        Map<String, String> request = Map.of(
                "username", "user1",
                "password", "password"
        );

        ResponseEntity<?> response = authController.login(request);

        assertEquals(200, response.getStatusCodeValue());

        Map<String, Object> body = (Map<String, Object>) response.getBody();
        assertEquals("user1", body.get("username"));
        assertEquals("dummy-jwt-token", body.get("token"));
        assertEquals(Set.of("ROLE_USER"), Set.copyOf((List<String>) body.get("roles")));

        System.out.println("JWT Token: " + body.get("token"));

        verify(jwtTokenService, times(1)).generateToken("user1", List.of("ROLE_USER"));
    }
}
