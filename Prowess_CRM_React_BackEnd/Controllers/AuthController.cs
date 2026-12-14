using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ProwessCrm.Api.Models;
using ProwessCrm.Api.Services;

namespace ProwessCrm.Api.Controllers;

[ApiController]
[Route("auth")]   // frontend calls POST {BASE_URL}/auth/login
public class AuthController : ControllerBase
{
    private readonly IAuthService _auth;
    public AuthController(IAuthService auth) => _auth = auth;

    [HttpPost("login")]
    [AllowAnonymous]
    public async Task<ActionResult<LoginResponse>> Login([FromBody] LoginRequest req)
    {
        var user = await _auth.ValidateAsync(req.UserName, req.Password);

        // Same message for "no such user" and "wrong password" so accounts can't be probed.
        if (user is null)
            return Unauthorized(new ProblemDetails { Title = "Invalid employee ID or password", Status = 401 });

        if (user.Status == "Disabled")
            return StatusCode(403, new ProblemDetails { Title = "This account is deactivated. Contact your administrator.", Status = 403 });

        if (user.Status == "Invited")
            return StatusCode(403, new ProblemDetails { Title = "This account is not activated yet. Use the invite email first.", Status = 403 });

        var (token, expires) = _auth.CreateToken(user);
        return Ok(new LoginResponse
        {
            Token = token,
            ExpiresAtUtc = expires,
            User = new UserDto
            {
                Id = user.Id,
                Name = user.FullName,
                EmpId = user.EmpCode,
                Email = user.Email,
                Role = user.Role,
                Branch = user.Branch
            }
        });
    }

    // Use this on app start to check a stored token is still valid.
    [HttpGet("me")]
    [Authorize]
    public ActionResult<UserDto> Me() => Ok(new UserDto
    {
        Id = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!),
        Name = User.FindFirstValue(ClaimTypes.Name) ?? "",
        EmpId = User.FindFirstValue("empId") ?? "",
        Email = User.FindFirstValue(ClaimTypes.Email) ?? "",
        Role = User.FindFirstValue(ClaimTypes.Role) ?? "",
        Branch = User.FindFirstValue("branch") ?? ""
    });
}