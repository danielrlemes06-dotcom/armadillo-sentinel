FROM python:3.12-slim

WORKDIR /app

# Instala dependências primeiro (cache de layer) — rebuilds de código ficam rápidos
COPY pyproject.toml ./
RUN pip install --no-cache-dir .

# Copia código e configuração do Streamlit
COPY src ./src
COPY .streamlit ./.streamlit

RUN useradd --create-home sentinel
USER sentinel

EXPOSE 8501
CMD ["streamlit", "run", "src/armadillo_sentinel/dashboard.py"]