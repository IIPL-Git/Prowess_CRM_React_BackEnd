using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Data.SqlClient;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using ProwessCrm.Api.Models;
using ProwessCrm.Api.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();

// Database: reads "connstr" from appsettings.json / appsettings.Development.json
var connStr = builder.Configuration.GetConnectionString("connstr")
    ?? throw new InvalidOperationException("ConnectionStrings:connstr is missing in appsettings.");

// A new SqlConnection per request. ASP.NET disposes it for you when the request ends.
builder.Services.AddScoped(_ => new SqlConnection(connStr));

// ── Auth (JWT) ───────────────────────────────────────────────
builder.Services.Configure<JwtSettings>(builder.Configuration.GetSection("Jwt"));
builder.Services.AddScoped<IAuthService, AuthService>();

var jwt = builder.Configuration.GetSection("Jwt").Get<JwtSettings>()
    ?? throw new InvalidOperationException("Jwt section is missing in appsettings.");
if (string.IsNullOrWhiteSpace(jwt.Key) || jwt.Key.Length < 32)
    throw new InvalidOperationException("Jwt:Key must be at least 32 characters.");

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwt.Issuer,
            ValidateAudience = true,
            ValidAudience = jwt.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwt.Key)),
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromMinutes(1)
        };
    });
builder.Services.AddAuthorization();

// Swagger (with an Authorize button so you can paste the JWT and test protected endpoints)
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Name = "Authorization",
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT",
        In = ParameterLocation.Header,
        Description = "Paste the token returned by POST /auth/login"
    });
    c.AddSecurityRequirement(new OpenApiSecurityRequirement
    {
        {
            new OpenApiSecurityScheme { Reference = new OpenApiReference { Type = ReferenceType.SecurityScheme, Id = "Bearer" } },
            Array.Empty<string>()
        }
    });
});

// CORS for the React app
//builder.Services.AddCors(options =>
//{
//    options.AddPolicy("AllowFrontend", policy =>
//    {
//        policy.WithOrigins("http://localhost:3000")
//              .AllowAnyHeader()
//              .AllowAnyMethod();
//    });
//});

builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowFrontend", policy =>
    {
        policy.SetIsOriginAllowed(origin =>
        {
            var host = new Uri(origin).Host;
            return host == "localhost" || host == "127.0.0.1";
        })
              .AllowAnyHeader()
              .AllowAnyMethod();
    });
});

var app = builder.Build();

// Swagger
if (app.Environment.IsDevelopment() || app.Environment.IsProduction())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

if (!app.Environment.IsDevelopment())
    app.UseHttpsRedirection();
app.UseCors("AllowFrontend");   // must be before UseAuthentication / UseAuthorization
app.UseAuthentication();        // NEW: must come before UseAuthorization
app.UseAuthorization();

// Row-level security: tell SQL Server which tenant this request belongs to (after login)
app.Use(async (ctx, next) =>
{
    var tid = ctx.User.FindFirst("tenantId")?.Value;
    if (int.TryParse(tid, out var tenantId))
    {
        var con = ctx.RequestServices.GetRequiredService<SqlConnection>();
        if (con.State != System.Data.ConnectionState.Open) await con.OpenAsync();
        await using var cmd = new SqlCommand("sys.sp_set_session_context", con)
        { CommandType = System.Data.CommandType.StoredProcedure };
        cmd.Parameters.AddWithValue("@key", "tenant_id");
        cmd.Parameters.AddWithValue("@value", tenantId);
        cmd.Parameters.AddWithValue("@read_only", true);
        await cmd.ExecuteNonQueryAsync();
    }
    await next();
});

app.MapControllers();

app.Run();