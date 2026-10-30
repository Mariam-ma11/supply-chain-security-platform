# CI/CD & Deployment Design

## 1. CI/CD Pipeline
Pull Request → GitHub Actions → Lint → Automated Tests → Security Checks → Code Review → Merge

## 2. Services
- Backend: API and scan management
- Database: Store projects and scan results
- Queue: Schedule scanning jobs
- Frontend: User interface
- Scanner Workers: Execute security scans in isolated environments

## 3. Local Deployment
Docker Compose will be used to run the services locally.

## 4. Environment Variables
- DATABASE_URL
- REDIS_URL
- GITHUB_WEBHOOK_SECRET
- JWT_SECRET
- FRONTEND_URL
- LOG_LEVEL

Never commit actual secrets to GitHub.

## 5. Logs & Health Checks
- Structured application logs
- Backend /health endpoint
- Database and queue health checks
- Scanner worker monitoring
- No passwords or tokens in logs
