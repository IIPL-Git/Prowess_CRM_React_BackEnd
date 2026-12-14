using System.ComponentModel.DataAnnotations;

namespace ProwessCrm.Api.Models;

// One row for the UserMaster list. Property names become camelCase JSON:
// id, name, emp, email, mobile, role, branch, manager, status, lang, last
public class UserListItem
{
    public int Id { get; set; }                       // crm.users.user_id
    public string Name { get; set; } = "";
    public string Emp { get; set; } = "";             // employee_code
    public string Email { get; set; } = "";
    public string Mobile { get; set; } = "";
    public string Role { get; set; } = "";            // sales | manager | director | admin ...
    public string Branch { get; set; } = "";
    public string Manager { get; set; } = "";         // manager's full name
    public string Status { get; set; } = "";          // Active | Invited | Disabled
    public string Lang { get; set; } = "English";
    public string Last { get; set; } = "Not signed in yet";
}

// Body for POST /users and PUT /users/{id}
public class UserSaveRequest
{
    [Required(ErrorMessage = "Enter the full name")] public string Name { get; set; } = "";
    [Required(ErrorMessage = "Enter the employee ID")] public string Emp { get; set; } = "";
    [Required, EmailAddress(ErrorMessage = "Enter a valid work email")] public string Email { get; set; } = "";
    public string? Mobile { get; set; }
    [Required] public string Role { get; set; } = "sales";
    public string? Branch { get; set; }
    public string? Manager { get; set; }
    [Required] public string Status { get; set; } = "Active";
    public string? Lang { get; set; }
    public string? Password { get; set; }             // optional; empty on create = a temporary one is generated
}

public class UserSaveResult
{
    public int Id { get; set; }
    public string? TempPassword { get; set; }         // shown once to the administrator
}

public class SetPasswordRequest
{
    public string? Password { get; set; }             // empty = generate a temporary password
}