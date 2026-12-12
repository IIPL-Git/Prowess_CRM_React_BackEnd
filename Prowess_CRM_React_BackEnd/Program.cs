using Microsoft.Data.SqlClient;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();

// Database: reads DefaultConnection from appsettings.json / appsettings.Development.json
var connStr = builder.Configuration.GetConnectionString("connstr")
    ?? throw new InvalidOperationException("DefaultConnection is missing in appsettings.");

// A new SqlConnection per request. ASP.NET disposes it for you when the request ends.
builder.Services.AddScoped(_ => new SqlConnection(connStr));

// Swagger
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

// CORS for the React app
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowFrontend", policy =>
    {
        policy.WithOrigins("http://localhost:3000")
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

app.UseHttpsRedirection();
app.UseCors("AllowFrontend");   // must be before UseAuthorization
app.UseAuthorization();

app.MapControllers();

app.Run();