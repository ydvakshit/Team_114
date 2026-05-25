import os
import sys
import uvicorn

def main():
    service_name = os.environ.get("SERVICE_NAME", "api-gateway")
    print(f"Starting ISOTRIX service: {service_name}")
    
    # Map service names to their files and application objects
    service_map = {
        "api-gateway": ("api_gateway", "app", 8000),
        "red-team-engine": ("red_team", "app", 8001),
        "blue-team-engine": ("blue_team", "app", 8002),
        "llm-sandbox": ("llm_sandbox", "app", 8003),
        "monitoring-service": ("monitoring", "app", 8004),
        "audit-logger": ("audit_logger", "app", 8005)
    }
    
    if service_name not in service_map:
        print(f"Unknown service name: {service_name}")
        sys.exit(1)
        
    module_name, app_name, default_port = service_map[service_name]
    port = int(os.environ.get("PORT", default_port))
    
    # We run uvicorn programmatically
    # The reload option is great for local development
    uvicorn.run(
        f"{module_name}:{app_name}",
        host="0.0.0.0",
        port=port,
        reload=True
    )

if __name__ == "__main__":
    main()
