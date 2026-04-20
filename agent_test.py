from google import genai
from google.genai.types import HttpOptions

# 1. Setup client with STABLE API version (v1)
client = genai.Client(
    api_key="AIzaSyCZbLVycsJ7h9cB9l6uhTYTDnnj5XTd2M0",
    http_options=HttpOptions(api_version="v1") 
)

# 2. Use 'gemini-2.5-flash-lite' 
# This is the 2026 standard for high-speed free tier usage
prompt = input("Enter your prompt: ")

try:
    response = client.models.generate_content(
        model="gemini-2.5-flash-lite", 
        contents=prompt
    )
    print("\nAI Response:")
    print("-" * 30)
    print(response.text)
    print("-" * 30)
    
except Exception as e:
    print(f"\nFailed! Error details: {e}")
