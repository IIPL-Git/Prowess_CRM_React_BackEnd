using System.ComponentModel.DataAnnotations;

namespace ProwessCrm.Api.Models;

// Body sent by the React login screen: api.login(userName, password)
public class LoginRequest
{
    [Required(ErrorMessage = "Enter your employee ID or work email")]
    public string UserName { get; set; } = string.Empty;

    [Required(ErrorMessage = "Enter your password")]
    public string Password { get; set; } = string.Empty;
}

// Returned to the React app. api.js stores `token` automatically.
public class LoginResponse
{
    public string Token { get; set; } = string.Empty;
    public DateTime ExpiresAtUtc { get; set; }
    public UserDto User { get; set; } = new();
}

public class UserDto
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string EmpId { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string Role { get; set; } = string.Empty;   // sales | manager | director | admin
    public string Branch { get; set; } = string.Empty;
}

// Row read from crm.users (internal, never sent to the client)
public class UserRecord
{
    public int Id { get; set; }
    public int TenantId { get; set; }
    public string FullName { get; set; } = string.Empty;
    public string EmpCode { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string Role { get; set; } = string.Empty;
    public string Branch { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;  // Active | Invited | Disabled
    public string? DecryptedPassword { get; set; }
}

public class JwtSettings
{
    public string Key { get; set; } = string.Empty;       // 32+ characters
    public string Issuer { get; set; } = "ProwessCrm";
    public string Audience { get; set; } = "ProwessCrmWeb";
    public int ExpiryMinutes { get; set; } = 480;         // 8 hours, matches the Settings screen
}