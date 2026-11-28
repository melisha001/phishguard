package com.phishguard.service;

import com.phishguard.dto.AuthResponse;
import com.phishguard.dto.LoginRequest;
import com.phishguard.dto.RegisterRequest;
import com.phishguard.dto.UpdateProfileRequest;
import com.phishguard.dto.UserProfileResponse;

public interface AuthService {
    AuthResponse register(RegisterRequest request);
    AuthResponse login(LoginRequest request);
    UserProfileResponse getCurrentUserProfile();
    UserProfileResponse updateProfile(UpdateProfileRequest request);
}
