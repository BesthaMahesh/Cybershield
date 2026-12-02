.PHONY: reset-demo test e2e backend frontend

reset-demo:
	python scripts/reset_demo.py

test:
	python -m pytest backend/tests/ -v

e2e:
	python scripts/run_e2e_isolated.py

backend:
	python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload

frontend:
	cd frontend && npm run dev
