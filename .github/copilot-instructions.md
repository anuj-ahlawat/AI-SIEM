<!-- Use this file to provide workspace-specific custom instructions to Copilot. For more details, visit https://code.visualstudio.com/docs/copilot/copilot-customization#_use-a-githubcopilotinstructionsmd-file -->

# AI-Powered SIEM Platform - Development Guidelines

## Project Overview
This is a full-stack SIEM (Security Information and Event Management) platform with:
- **Backend**: FastAPI (Python) with multi-engine threat detection
- **Frontend**: Next.js (TypeScript) with modern UI
- **ML**: Scikit-learn for anomaly detection
- **Architecture**: Modular, scalable design

## Technology Stack
- **Backend**: FastAPI, Uvicorn, Pydantic, SQLAlchemy (optional)
- **Frontend**: Next.js, React, TypeScript, Tailwind CSS, Recharts
- **Data Processing**: Pandas, NumPy
- **Machine Learning**: Scikit-learn
- **Database**: PostgreSQL (optional)

## Code Organization

### Backend (`/backend`)
- `main.py` - FastAPI application entry point
- `app/api/routes.py` - API endpoint definitions
- `app/detection/` - Detection engines (threat intelligence, signature, rule-based, ML, correlation)
- `app/alerts.py` - Alert service for managing security alerts
- `app/logs.py` - Log service for managing security logs
- `app/models/schemas.py` - Pydantic schemas for API requests/responses

### Frontend (`/frontend`)
- `app/page.tsx` - Home page with hero section
- `app/dashboard/page.tsx` - Security dashboard
- `app/alerts/page.tsx` - Alerts panel
- `app/logs/page.tsx` - Log explorer
- `app/upload/page.tsx` - Log upload interface
- `src/components/` - Reusable React components
- `src/lib/` - Utility functions and API client

## Key Design Patterns

### Detection Pipeline
1. Parse logs (CSV, JSON, TXT)
2. Run through 5 detection engines in sequence
3. Generate alerts with severity and confidence
4. Store results for dashboard visualization

### API Response Format
All API responses follow standard format with proper HTTP status codes and error handling.

### State Management
- Frontend: React hooks for state management
- Backend: In-memory stores (can be extended to database)

## Development Guidelines

### Python Backend
- Follow PEP 8 style guidelines
- Use type hints for all functions
- Add docstrings to classes and functions
- Use dataclasses for data structures
- Implement proper error handling

### TypeScript/React Frontend
- Use TypeScript strictly (no `any` types)
- Create reusable, well-documented components
- Use Tailwind CSS for styling
- Implement proper error boundaries
- Keep components focused and small

### Detection Engines
- Each engine inherits from `DetectionEngine` abstract class
- Implement `detect()` and `get_name()` methods
- Return `SecurityAlert` objects on detections
- Handle exceptions gracefully

## Important Files & Their Roles

### Core Detection
- `detection/core.py` - Defines `SecurityLog`, `SecurityAlert`, `DetectionEngine` base class
- `detection/log_parser.py` - Parses various log formats
- `detection/__init__.py` - `DetectionPipeline` orchestrates all engines

### APIs
- `api/routes.py` - All SIEM API endpoints

### Services
- `alerts.py` - Alert storage and retrieval
- `logs.py` - Log storage and retrieval

## Testing Workflow

1. Start backend: `python -m uvicorn main:app --reload` from `/backend`
2. Start frontend: `npm run dev` from `/frontend`
3. Upload sample logs from `datasets/` folder
4. Check API responses at `http://localhost:8000/docs`
5. View frontend at `http://localhost:3000`

## Common Tasks

### Add New Detection Engine
1. Create file in `app/detection/`
2. Implement `DetectionEngine` interface
3. Add to `DetectionPipeline.engines` list in `__init__.py`

### Add New API Endpoint
1. Add route function in `app/api/routes.py`
2. Define request/response schemas in `app/models/schemas.py`
3. Implement service layer logic in `alerts.py` or `logs.py`

### Add New Frontend Page
1. Create new directory in `app/` (e.g., `app/new-page/`)
2. Create `page.tsx` with `'use client'` directive
3. Import and use components from `src/components/`
4. Add to navigation in `page.tsx`

## Environment Variables

### Backend (.env)
```
HOST=0.0.0.0
PORT=8000
CORS_ORIGINS=http://localhost:3000
DEBUG=True
```

### Frontend (.env.local)
```
NEXT_PUBLIC_API_URL=http://localhost:8000/api
```

## Performance Considerations

- Detection pipeline processes logs sequentially
- In-memory storage suitable for development
- Database integration recommended for production
- ML model training happens offline
- Dashboard statistics calculated from alert data

## Security Notes

- All inputs validated with Pydantic
- CORS configured for localhost
- Sensitive data should never be logged
- API authentication should be added for production
- Rate limiting recommended for API endpoints

## Resources

- FastAPI Docs: https://fastapi.tiangolo.com/
- Next.js Docs: https://nextjs.org/docs
- Scikit-learn: https://scikit-learn.org/
- Tailwind CSS: https://tailwindcss.com/
- Recharts: https://recharts.org/

## Common Issues & Solutions

1. **CORS Errors**: Check `CORS_ORIGINS` in backend .env
2. **API Connection**: Ensure backend running on correct port
3. **Import Errors**: Check Python paths and virtual environment
4. **Type Errors (TS)**: Run `npm run build` to catch TypeScript errors
5. **ML Model Issues**: Ensure sample data available for training

## Future Enhancements

- Database integration (PostgreSQL)
- User authentication
- Advanced ML models (LSTM, Autoencoder)
- Alert notifications (email, Slack)
- Custom rule builder UI
- Incident response workflows
- Agent for log collection
- Historical analysis

---

Last Updated: March 2024
