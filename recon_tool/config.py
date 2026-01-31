import os
import sys

class Config:
    # API Keys - Set these in your environment variables or .env file
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "Paste Your Key Here")
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "Paste Your Key Here")
    
    # Tool Configuration
    TIMEOUT = 10
    MAX_RETRIES = 3
    USER_AGENT = "ReconTool/1.0"
    
    # Rate Limiting (Requests per minute)
    # Adjust based on your API plan
    RATE_LIMITS = {
        "virustotal": 4,  # Free tier is usually 4/min
        "abuseipdb": 10   # Free tier limit
    }

    # Output Directory (Relative to the executable/project root)
    if getattr(sys, 'frozen', False):
        # If running as a bundled executable
        BASE_DIR = os.path.dirname(sys.executable)
    else:
        # If running as source
        BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        
    OUTPUT_DIR = os.path.join(BASE_DIR, "reports")
