using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity.Data;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using ProwessCrm.Api.Models;
using System.Data;
using System.Security.Cryptography;

namespace ProwessCrm.Api.Controllers;

[ApiController]
[Route("users")]
[Authorize]
public class UsersController : ControllerBase
{
    private readonly SqlConnection _con;
    private readonly string _passPhrase;
    private int TenantId => int.Parse(User.FindFirst("tenantId")?.Value ?? "0");

    public UsersController(SqlConnection con, IConfiguration cfg)
    {
        _con = con;
        _passPhrase = cfg["Security:PasswordPassPhrase"]
            ?? throw new InvalidOperationException("Security:PasswordPassPhrase is missing in appsettings.");
    }

    // GET /users
    [HttpGet]
    public async Task<ActionResult<List<UserListItem>>> List()
    {
        await EnsureOpen();
        var list = new List<UserListItem>();
        await using var cmd = Proc('L');
        await using var rd = await cmd.ExecuteReaderAsync();
        while (await rd.ReadAsync())
        {
            var last = rd["last_sign_in_at"] as DateTimeOffset?;
            list.Add(new UserListItem
            {
                Id = rd.GetInt32(rd.GetOrdinal("user_id")),
                Name = rd["full_name"] as string ?? "",
                Emp = rd["employee_code"] as string ?? "",
                Email = rd["email"] as string ?? "",
                Mobile = rd["mobile"] as string ?? "",
                Role = (rd["role_key"] as string ?? "sales").ToLowerInvariant(),
                Branch = rd["branch_name"] as string ?? "",
                Manager = rd["manager_name"] as string ?? "",
                Status = rd["status"] as string ?? "",
                Lang = rd["language"] as string ?? "English",
                Last = last.HasValue
                    ? last.Value.ToLocalTime().ToString("d MMM yyyy, HH:mm")
                    : "Not signed in yet"
            });
        }
        return list;
    }

    // POST /users   (administrator or management only)
    [HttpPost]
    [Authorize(Roles = "admin,director")]
    public async Task<ActionResult<UserSaveResult>> Create([FromBody] UserSaveRequest req)
    {
        var temp = string.IsNullOrWhiteSpace(req.Password) ? NewTempPassword() : null;
        // a user created here can sign in straight away with the password the admin shares
        req.Password = temp ?? req.Password;
        req.Status = "Active";
        return await Save(null, req, temp);
    }

    // PUT /users/5
    [HttpPut("{id:int}")]
    [Authorize(Roles = "admin,director")]
    public async Task<ActionResult<UserSaveResult>> Update(int id, [FromBody] UserSaveRequest req)
    {
        req.Password = string.IsNullOrWhiteSpace(req.Password) ? null : req.Password;   // null = keep current
        return await Save(id, req, null);
    }

    // POST /users/5/reset-password   body: { "password": "" }  (empty = generate one)
    [HttpPost("{id:int}/reset-password")]
    [Authorize(Roles = "admin,director")]
    public async Task<ActionResult<UserSaveResult>> ResetPassword(int id, [FromBody] SetPasswordRequest? req)
    {
        var temp = string.IsNullOrWhiteSpace(req?.Password) ? NewTempPassword() : null;
        var pw = temp ?? req!.Password!;
        try
        {
            await EnsureOpen();
            await using var cmd = Proc('P');
            cmd.Parameters.Add("@user_id", SqlDbType.Int).Value = id;
            cmd.Parameters.Add("@password", SqlDbType.NVarChar, 200).Value = pw;
            cmd.Parameters.Add("@passPhrase", SqlDbType.NVarChar, 50).Value = _passPhrase;
            await cmd.ExecuteNonQueryAsync();
            return new UserSaveResult { Id = id, TempPassword = temp };
        }
        catch (SqlException ex) { return Fail(ex); }
    }

    // ── helpers ──────────────────────────────────────────────
    private async Task<ActionResult<UserSaveResult>> Save(int? id, UserSaveRequest r, string? temp)
    {
        try
        {
            await EnsureOpen();
            await using var cmd = Proc('S');
            cmd.Parameters.Add("@user_id", SqlDbType.Int).Value = (object?)id ?? DBNull.Value;
            cmd.Parameters.Add("@employee_code", SqlDbType.NVarChar, 30).Value = r.Emp.Trim().ToUpperInvariant();
            cmd.Parameters.Add("@full_name", SqlDbType.NVarChar, 120).Value = r.Name.Trim();
            cmd.Parameters.Add("@email", SqlDbType.NVarChar, 254).Value = r.Email.Trim();
            cmd.Parameters.Add("@mobile", SqlDbType.VarChar, 20).Value = (object?)r.Mobile ?? DBNull.Value;
            cmd.Parameters.Add("@role_key", SqlDbType.VarChar, 30).Value = r.Role;
            cmd.Parameters.Add("@branch_name", SqlDbType.NVarChar, 120).Value = (object?)r.Branch ?? DBNull.Value;
            cmd.Parameters.Add("@manager_name", SqlDbType.NVarChar, 120).Value = (object?)r.Manager ?? DBNull.Value;
            cmd.Parameters.Add("@status", SqlDbType.VarChar, 10).Value = r.Status;
            cmd.Parameters.Add("@language", SqlDbType.VarChar, 10).Value = r.Lang ?? "English";
            cmd.Parameters.Add("@password", SqlDbType.NVarChar, 200).Value = (object?)r.Password ?? DBNull.Value;
            cmd.Parameters.Add("@passPhrase", SqlDbType.NVarChar, 50).Value = _passPhrase;
            var outId = cmd.Parameters.Add("@new_id", SqlDbType.Int);
            outId.Direction = ParameterDirection.Output;
            await cmd.ExecuteNonQueryAsync();
            return new UserSaveResult { Id = (int)outId.Value, TempPassword = temp };
        }
        catch (SqlException ex) { return Fail(ex); }
    }

    private ActionResult Fail(SqlException ex)
    {
        if (ex.Number is 2627 or 2601) return Conflict(new { message = "Another user already has this employee ID or email." });
        if (ex.Number is >= 50001 and <= 50099) return BadRequest(new { message = ex.Message });
        return StatusCode(500, new { message = "Database error: " + ex.Message });
    }

    // one stored procedure, the mode letter picks the job: L = list, S = save, P = set password
    private SqlCommand Proc(char mode)
    {
        var cmd = new SqlCommand("crm.usp_users", _con) { CommandType = CommandType.StoredProcedure };
        cmd.Parameters.Add("@mode", SqlDbType.Char, 1).Value = mode.ToString();
        cmd.Parameters.Add("@tenant_id", SqlDbType.Int).Value = TenantId;
        return cmd;
    }

    private async Task EnsureOpen()
    {
        if (_con.State != ConnectionState.Open) await _con.OpenAsync();
    }

    private static string NewTempPassword()
    {
        const string chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        var bytes = RandomNumberGenerator.GetBytes(10);
        return new string(bytes.Select(b => chars[b % chars.Length]).ToArray());
    }
}