package com.mabit;


import com.mabit.controller.AuthController;
import com.mabit.entity.Role;
import com.mabit.entity.User;
import com.mabit.repository.RoleRepository;
import com.mabit.repository.UserRepository;
import com.mabit.service.JwtTokenService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.mockito.verification.VerificationMode;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.*;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.never;
import static org.mockito.ArgumentMatchers.any;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.*;

public class AuthControllerTest {


    @Mock
    private UserRepository userRepository;
    @Mock
    private RoleRepository roleRepository;


    @Mock
    private PasswordEncoder passwordEncoder;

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


    @BeforeEach
    void testRegister_Success() {
        when(userRepository.findByUsername("user1")).thenReturn(Optional.empty());


        Role role = new Role();
        role.setName("ROLE_USER");
        when(roleRepository.findByName("ROLE_USER")).thenReturn(Optional.of(role));


        when(passwordEncoder.encode("password")).thenReturn("encodedPassword");


        Map<String, String> request = Map.of(
                "username", "user1",
                "email", "user1@example.com",
                "password", "password"
        );


        ResponseEntity<?> response = authController.register(request);


        assertEquals(200, response.getStatusCodeValue());
        assertEquals("User registered successfully", response.getBody());


        verify(userRepository, times(1)).save(any(User.class));
    }




    @Test
    void testRegister_UsernameExists() {
        User existingUser = new User();
        when(userRepository.findByUsername("user1")).thenReturn(Optional.of(existingUser));

        Map<String, String> request = Map.of(
                "username", "user1",
                "email", "user1@example.com",
                "password", "password"
        );

        ResponseEntity<?> response = authController.register(request);

        assertEquals(400, response.getStatusCodeValue());
        assertEquals("Username already exists", response.getBody());

        // เพราะ username มีอยู่แล้ว save() ไม่ควรถูกเรียกเลย
        verify(userRepository, never()).save(any(User.class));
    }


    @Test
    void testLogin_Success() {
        User user = new User();
        user.setUsername("user1");
        Role role = new Role();
        role.setName("ROLE_USER");
        user.setRoles(Set.of(role));


        when(userRepository.findByUsername("user1")).thenReturn(Optional.of(user));
        when(authenticationManager.authenticate(any(UsernamePasswordAuthenticationToken.class)))
                .thenReturn(new UsernamePasswordAuthenticationToken("user1", "password"));
        when(jwtTokenService.generateToken("user1", Set.of("ROLE_USER").stream().toList()))
                .thenReturn("dummy-jwt-token");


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
    }
}


