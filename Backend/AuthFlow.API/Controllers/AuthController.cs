using AuthFlow.API.Data;
using AuthFlow.API.DTOs;
using AuthFlow.API.Models;
using AuthFlow.API.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OtpNet;

namespace AuthFlow.API.Controllers;

[ApiController]
[Route("api/auth")]
[Produces("application/json")]
public class AuthController : ControllerBase
{
    private readonly AuthDbContext _db;
    private readonly ITokenService _tokenService;

    public AuthController(AuthDbContext db, ITokenService tokenService)
    {
        _db = db;
        _tokenService = tokenService;
    }

    /// <summary>Register a new user. Password is hashed with BCrypt (work factor 12).</summary>
    [HttpPost("register")]
    [ProducesResponseType(StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Register([FromBody] RegisterRequest request)
    {
        if (await _db.Users.AnyAsync(u => u.Email == request.Email))
            return Conflict(new { error = "Email already registered." });

        var user = new AppUser
        {
            Email = request.Email.ToLowerInvariant(),
            FullName = request.FullName,
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(request.Password, workFactor: 12)
        };

        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        return StatusCode(201, new { user.Id, user.Email, user.FullName, message = "Registration successful." });
    }

    /// <summary>
    /// Login. Returns JWT + Refresh Token, or a 2FA challenge if enabled.
    /// </summary>
    [HttpPost("login")]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Login([FromBody] LoginRequest request)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == request.Email.ToLowerInvariant());
        if (user is null || !BCrypt.Net.BCrypt.Verify(request.Password, user.PasswordHash))
            return Unauthorized(new { error = "Invalid email or password." });

        // If 2FA is enabled, return a challenge (no tokens yet)
        if (user.TwoFactorEnabled)
            return Ok(new AuthResponse(string.Empty, string.Empty, DateTime.MinValue, RequiresTwoFactor: true));

        return Ok(await IssueTokensAsync(user));
    }

    /// <summary>Enable 2FA for a user — returns a TOTP secret and QR code URI.</summary>
    [HttpPost("2fa/enable")]
    [ProducesResponseType(typeof(Enable2FAResponse), StatusCodes.Status200OK)]
    public async Task<IActionResult> Enable2FA([FromBody] Enable2FARequest request)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == request.Email.ToLowerInvariant());
        if (user is null) return NotFound(new { error = "User not found." });

        // Generate a 20-byte TOTP secret
        var secretBytes = KeyGeneration.GenerateRandomKey(20);
        var base32Secret = Base32Encoding.ToString(secretBytes);

        user.TotpSecret = base32Secret;
        user.TwoFactorEnabled = true;
        await _db.SaveChangesAsync();

        var issuer = "AdvancedAuthFlow";
        var qrCodeUri = $"otpauth://totp/{issuer}:{user.Email}?secret={base32Secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30";

        return Ok(new Enable2FAResponse(
            base32Secret,
            qrCodeUri,
            "Scan the QR code URI with Google Authenticator, Authy, or any TOTP app."));
    }

    /// <summary>Verify 2FA TOTP code and complete login — returns JWT + Refresh Token.</summary>
    [HttpPost("2fa/verify")]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> VerifyTwoFactor([FromBody] TwoFactorVerifyRequest request)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == request.Email.ToLowerInvariant());
        if (user is null || !user.TwoFactorEnabled || string.IsNullOrEmpty(user.TotpSecret))
            return BadRequest(new { error = "2FA is not enabled for this account." });

        var secretBytes = Base32Encoding.ToBytes(user.TotpSecret);
        var totp = new Totp(secretBytes);
        var isValid = totp.VerifyTotp(request.Code, out _, VerificationWindow.RfcSpecifiedNetworkDelay);

        if (!isValid)
            return Unauthorized(new { error = "Invalid or expired 2FA code." });

        return Ok(await IssueTokensAsync(user));
    }

    /// <summary>
    /// Rotate refresh token. Old token is revoked and a new pair is issued.
    /// This pattern limits the window of token theft attacks.
    /// </summary>
    [HttpPost("refresh")]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> RefreshToken([FromBody] RefreshTokenRequest request)
    {
        var storedToken = await _db.RefreshTokens
            .Include(rt => rt.User)
            .FirstOrDefaultAsync(rt => rt.Token == request.RefreshToken);

        if (storedToken is null || !storedToken.IsActive)
            return Unauthorized(new { error = "Invalid or expired refresh token." });

        // Rotate: revoke the current token and issue a new pair
        storedToken.IsRevoked = true;
        await _db.SaveChangesAsync();

        return Ok(await IssueTokensAsync(storedToken.User));
    }

    /// <summary>Revoke all active sessions for a user (logout from all devices).</summary>
    [HttpPost("revoke/{userId:guid}")]
    public async Task<IActionResult> RevokeAll(Guid userId)
    {
        var tokens = await _db.RefreshTokens
            .Where(rt => rt.UserId == userId && !rt.IsRevoked)
            .ToListAsync();

        tokens.ForEach(t => t.IsRevoked = true);
        await _db.SaveChangesAsync();

        return Ok(new { message = "All active sessions revoked.", revokedCount = tokens.Count });
    }

    private async Task<AuthResponse> IssueTokensAsync(AppUser user)
    {
        var accessToken = _tokenService.GenerateAccessToken(user);
        var refreshTokenValue = _tokenService.GenerateRefreshToken();

        _db.RefreshTokens.Add(new RefreshToken
        {
            UserId = user.Id,
            Token = refreshTokenValue,
            ExpiresAt = DateTime.UtcNow.AddDays(7)
        });
        await _db.SaveChangesAsync();

        return new AuthResponse(accessToken, refreshTokenValue, DateTime.UtcNow.AddMinutes(15));
    }
}
