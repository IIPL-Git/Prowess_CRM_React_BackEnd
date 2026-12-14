using System.Data;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using ProwessCrm.Api.Models;

namespace ProwessCrm.Api.Services;

public interface IAuthService
{
    Task<UserRecord?> ValidateAsync(string userName, string password);
    (string token, DateTime expiresUtc) CreateToken(UserRecord user);
}

public class AuthService : IAuthService
{
    private readonly SqlConnection _con;
    private readonly string _passPhrase;
    private readonly string _tenantSlug;
    private readonly JwtSettings _jwt;

    public AuthService(SqlConnection con, IConfiguration cfg, IOptions<JwtSettings> jwt)
    {
        _con = con;
        _passPhrase = cfg["Security:PasswordPassPhrase"]
            ?? throw new InvalidOperationException("Security:PasswordPassPhrase is missing in appsettings.");
        _tenantSlug = cfg["Security:TenantSlug"] ?? "sahyadri";
        _jwt = jwt.Value;
    }

    public async Task<UserRecord?> ValidateAsync(string userName, string password)
    {
        if (_con.State != ConnectionState.Open) await _con.OpenAsync();

        // 1. tenant id (crm.tenants has no tenant_id column, so row-level security does not hide it)
        int tenantId;
        await using (var t = new SqlCommand("SELECT id FROM crm.tenants WHERE slug = @slug", _con))
        {
            t.Parameters.Add("@slug", SqlDbType.NVarChar, 60).Value = _tenantSlug;
            var o = await t.ExecuteScalarAsync();
            if (o is null) return null;
            tenantId = Convert.ToInt32(o);
        }

        // 2. tell SQL Server which tenant this connection works for (row-level security)
        await using (var s = new SqlCommand("sys.sp_set_session_context", _con) { CommandType = CommandType.StoredProcedure })
        {
            s.Parameters.AddWithValue("@key", "tenant_id");
            s.Parameters.AddWithValue("@value", tenantId);
            s.Parameters.AddWithValue("@read_only", true);
            await s.ExecuteNonQueryAsync();
        }

        // 3. find the user by id or email and decrypt the stored password
        const string sql = @"
SELECT TOP 1
       u.user_id, u.tenant_id, u.full_name, u.employee_code, u.email, u.status,
       r.role_key,
       ISNULL(b.name, N'') AS branch_name,
       CONVERT(NVARCHAR(200), DecryptByPassPhrase(@passPhrase, u.password_hash)) AS decrypted_password
FROM   crm.users u
JOIN   crm.roles r ON r.id = u.role_id
LEFT JOIN crm.branches b ON b.id = u.branch_id
WHERE  u.tenant_id = @tenantId AND (u.user_id = @id OR u.email = @userName);";

        await using var cmd = new SqlCommand(sql, _con);
        cmd.Parameters.Add("@tenantId", SqlDbType.Int).Value = tenantId;
        cmd.Parameters.Add("@passPhrase", SqlDbType.NVarChar, 50).Value = _passPhrase;
        cmd.Parameters.Add("@userName", SqlDbType.NVarChar, 254).Value = userName.Trim();
        cmd.Parameters.Add("@id", SqlDbType.Int).Value = int.TryParse(userName.Trim(), out var uid) ? uid : -1;

        await using var rd = await cmd.ExecuteReaderAsync();
        if (!await rd.ReadAsync()) return null;

        var user = new UserRecord
        {
            Id = rd.GetInt32(rd.GetOrdinal("user_id")),
            TenantId = rd.GetInt32(rd.GetOrdinal("tenant_id")),
            FullName = rd["full_name"] as string ?? "",
            EmpCode = rd["employee_code"] as string ?? "",
            Email = rd["email"] as string ?? "",
            Role = (rd["role_key"] as string ?? "sales").ToLowerInvariant(),
            Branch = rd["branch_name"] as string ?? "",
            Status = rd["status"] as string ?? "",
            DecryptedPassword = rd["decrypted_password"] as string
        };

        if (string.IsNullOrEmpty(user.DecryptedPassword)) return null;

        var a = Encoding.UTF8.GetBytes(user.DecryptedPassword);
        var b = Encoding.UTF8.GetBytes(password);
        if (a.Length != b.Length || !CryptographicOperations.FixedTimeEquals(a, b)) return null;

        user.DecryptedPassword = null;   // never keep it around
        return user;
    }

    public (string token, DateTime expiresUtc) CreateToken(UserRecord user)
    {
        var expires = DateTime.UtcNow.AddMinutes(_jwt.ExpiryMinutes);
        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new Claim(JwtRegisteredClaimNames.Email, user.Email),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new Claim(ClaimTypes.Name, user.FullName),
            new Claim(ClaimTypes.Role, user.Role),
            new Claim("empId", user.EmpCode),
            new Claim("branch", user.Branch),
            new Claim("tenantId", user.TenantId.ToString())   // used for row-level security on later requests
        };
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_jwt.Key));
        var token = new JwtSecurityToken(
            issuer: _jwt.Issuer,
            audience: _jwt.Audience,
            claims: claims,
            expires: expires,
            signingCredentials: new SigningCredentials(key, SecurityAlgorithms.HmacSha256));
        return (new JwtSecurityTokenHandler().WriteToken(token), expires);
    }
}