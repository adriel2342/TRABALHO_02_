
#dockerfile
FROM python:3.10-slim 

WORKDIR /Trabalho_02_final

COPY . .

COPY requirements.txt . 

RUN pip install --no-cache-dir -r requirements.txt

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import os, json; assert os.path.exists('ativos.json') and os.access('ativos.json', os.W_OK); json.load(open('ativos.json', encoding='utf-8'))" || exit 1 

CMD ["python", "-u","menu.py"]