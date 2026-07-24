namespace AuthFlow.API.DTOs;

public record RegisterRequest(string Email, string Password, string FullName);
public record LoginRequest(string Email, string Password);
public record TwoFactorVerifyRequest(string Email, string Code);
public record RefreshTokenRequest(string RefreshToken);
public record Enable2FARequest(string Email);

public record AuthResponse(
    string AccessToken,
    string RefreshToken,
    DateTime ExpiresAt,
    bool RequiresTwoFactor = false);

public record Enable2FAResponse(
    string Secret,
    string QrCodeUri,
    string Instructions);
