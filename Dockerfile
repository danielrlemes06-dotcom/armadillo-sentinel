FROM python:3.12-slim

WORKDIR /app

# 1. Copia apenas pyproject.toml para cache de dependências
COPY pyproject.toml ./

# 2. Cria estrutura mínima do pacote para o pip install -e . funcionar
RUN mkdir -p src/armadillo_sentinel && touch src/armadillo_sentinel/__init__.py

# 3. Instala dependências (layer cacheado enquanto pyproject.toml não mudar)
RUN pip install --no-cache-dir -e .

# 4. Copia o código real
COPY src ./src
COPY .streamlit ./.streamlit

# 5. Reinstala apenas o pacote (sem deps, rápido)
RUN pip install --no-cache-dir --no-deps -e .

RUN useradd --create-home sentinel
USER sentinel

EXPOSE 8501
CMD ["streamlit", "run", "src/armadillo_sentinel/dashboard.py"]