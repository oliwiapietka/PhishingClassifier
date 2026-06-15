### 1. Installation
```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -r requirements.txt
```

### 2. Running
```bash
# 1. Prepare dataset
python main.py --mode prepare

# 2. Train model
python main.py --mode train

# 3. Stream (certstream)
python main.py --mode stream

# 4. Generate report
python main.py --mode report

# 5. Recheck historical domains (GSB, VT, URLhaus) 30–60 days old
# for check provide api keys in .env file (example.env -> .env)
python main.py --mode recheck --hours-from 720 --hours-to 1440

# 6. Generate charts
python main.py --mode charts

```