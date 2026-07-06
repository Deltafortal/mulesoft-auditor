# Mulesoft Auditor

Lo strumento analizza file XML e YAML per cercare problemi di best practice e sicurezza


## Requisiti
- macOS con Homebrew installato
- Python 3.11
- Ollama


## Installazione

### Clona la repository


### Crea il virtual environment
- python -m venv .venv
- source .venv/bin/activate


### Installa le dipendenze
- pip install -r requirements.txt
- pip install -e


### Scarica il modello AI
brew install ollama
ollama pull qwen2.5-coder:7b


## Utilizo

- Assicurati che ollama sia avviato con ollama serve
- python main.py /path/to/mulesoft-project --api-name nome-della-api --format csv tsv json

- python main.py /path/to/mulesoft-project --no-ai (lancia lo script senza AI)