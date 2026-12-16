"""AWS Lambda entry via Mangum (alternative to Lambda Web Adapter + uvicorn)."""
from mangum import Mangum
# Imported when api.main exists (T011+)
from sentinel_brief.api.main import app
handler = Mangum(app, lifespan="off")
