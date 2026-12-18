.PHONY: help install dev build test test-api up down logs ps seed backup restore shell lint clean

PY ?= python3
API ?= http://127.0.0.1:8000/api/v1

help:
	@echo "CYBER NEXUS ENTERPRISE"
	@echo "  make install   تثبيت اعتماديات الخادم والواجهة"
	@echo "  make dev       تشغيل الخادم محلياً (SQLite، منفذ 8000)"
	@echo "  make build     بناء الواجهة إلى backend/app/static"
	@echo "  make test      تشغيل اختبارات pytest"
	@echo "  make up        تشغيل المكدّس الكامل (Docker)"
	@echo "  make down      إيقاف المكدّس"
	@echo "  make logs      متابعة سجلات الخادم والعامل"
	@echo "  make seed      تهيئة المخطط + CVE + حساب المدير"
	@echo "  make backup    نسخة احتياطية من قاعدة البيانات والملفات"

install:
	cd backend && $(PY) -m pip install -r requirements.txt
	cd frontend && npm install

dev:
	cd backend && DATABASE_URL="sqlite:///./cybernexus.db" DATA_DIR="./data" DEMO_MODE=true \
		uvicorn app.main:app --reload --port 8000

build:
	cd frontend && npm run build

test:
	cd backend && $(PY) -m pytest -q

up:
	docker compose up -d --build

down:
	docker compose down

ps:
	docker compose ps

logs:
	docker compose logs -f backend worker

seed:
	docker compose exec backend python -m app.seed

backup:
	@mkdir -p backups
	docker compose exec -T db pg_dump -U $$POSTGRES_USER cybernexus | gzip > backups/db-$$(date +%F-%H%M).sql.gz
	docker run --rm -v cybernexus_app_data:/data -v "$$PWD/backups":/backup alpine \
		tar czf /backup/data-$$(date +%F-%H%M).tar.gz -C /data .
	@echo "backups/ — انسخها إلى تخزين مشفّر خارجي"

shell:
	docker compose exec backend python

lint:
	cd backend && $(PY) -m compileall -q app && echo "python OK"
	cd frontend && npx tsc -b && echo "typescript OK"

clean:
	rm -rf frontend/node_modules frontend/dist backend/app/static backend/__pycache__ backend/app/__pycache__
	find backend -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
