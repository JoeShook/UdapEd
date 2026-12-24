using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using UdapEd.Server.Services.Outbound;

namespace UdapEd.Server.Extensions;

public static class OpenTelemetryExtensions
{
    public static WebApplicationBuilder AddOpenTelemetry(this WebApplicationBuilder builder)
    {
        var resourceBuilder = ResourceBuilder.CreateDefault().AddService(builder.Environment.ApplicationName);

        // The exporters take their clients from IHttpClientFactory under these names, and send to a collector on
        // this machine: an address the operator chose, which the outbound address guard would refuse.
        builder.Services.AddHttpClient("OtlpTraceExporter").CallsOperatorChosenAddress();
        builder.Services.AddHttpClient("OtlpMetricExporter").CallsOperatorChosenAddress();

        builder.Services.AddOpenTelemetry()
            .WithMetrics(metrics =>
            {
                metrics.SetResourceBuilder(resourceBuilder)
                    .AddAspNetCoreInstrumentation()
                    .AddRuntimeInstrumentation()
                    .AddHttpClientInstrumentation()
                    // .AddEventCountersInstrumentation(c =>
                    // {
                    //     // https://learn.microsoft.com/en-us/dotnet/core/diagnostics/available-counters
                    //     c.AddEventSources(
                    //         "Microsoft.AspNetCore.Hosting",
                    //         "Microsoft-AspNetCore-Server-Kestrel",
                    //         "System.Net.Http",
                    //         "System.Net.Sockets",
                    //         "System.Net.NameResolution",
                    //         "System.Net.Security");
                    // })
                    .AddOtlpExporter(otlpOptions =>
                    {
                        otlpOptions.Endpoint = new Uri("http://localhost:4317");
                    });
                ;
            })
            .WithTracing(builder =>
            {
                builder.SetResourceBuilder(resourceBuilder)
                    .AddHttpClientInstrumentation()
                    .AddAspNetCoreInstrumentation()
                    // .AddConsoleExporter();
                    .AddOtlpExporter(otlpOptions =>
                    {
                        otlpOptions.Endpoint = new Uri("http://localhost:4317");
                    });
            });

        return builder;
    }
}
