"""Widely used package names, for spotting names that imitate them.

This is a snapshot of names people commonly mistype, not a popularity ranking.
A package is only reported when it is one edit away from a name here and is not
itself listed.
"""

PYPI = frozenset("""
aiofiles aiohttp aiosqlite airflow alembic altair anthropic anyio apscheduler argon2-cffi arrow asyncpg attrs authlib
autogen azure-identity babel bcrypt beautifulsoup4 black bleach blinker bokeh boto boto3 botocore bottle build cachetools
celery certifi cffi chardet charset-normalizer chromadb click cloudpickle colorama coloredlogs colorlog coverage crewai
cryptography cython dash dask datasets dateparser decorator deprecated dill discord discord-py distro django
djangorestframework dnspython docker docopt docutils duckdb elasticsearch execnet faiss-cpu faker fastapi fastmcp
filelock flake8 flask fonttools frozenlist fsspec gensim gevent gitpython google-auth graphql-core greenlet grpcio
gunicorn h11 h5py html5lib httpcore httplib2 httptools httpx huggingface-hub hypothesis idna imageio invoke ipython
isort itsdangerous jedi jinja2 jmespath joblib jsonschema jupyter keras kubernetes langchain langgraph litellm
llama-index loguru lxml lz4 mako markdown markdown-it-py markupsafe marshmallow matplotlib mcp mistune mock moto
msgpack multidict mypy mysqlclient networkx nltk notebook numba numpy nvidia oauthlib openai opencv-python openpyxl
orjson packaging pandas paramiko passlib pathspec peewee pendulum pexpect pillow pinecone pip pipenv platformdirs
playwright plotly pluggy poetry polars prometheus-client prompt-toolkit protobuf psutil psycopg psycopg2
psycopg2-binary pyarrow pyasn1 pycparser pycryptodome pycryptodomex pydantic pydantic-core pydub pygments pyjwt
pylint pymongo pymysql pynacl pyodbc pyopenssl pyparsing pyperclip pyright pyserial pyspark pytest pytest-asyncio
pytest-cov python-dateutil python-dotenv python-multipart pytz pyyaml pyzmq qdrant-client redis regex reportlab
requests requests-oauthlib rich rsa ruff s3fs sagemaker scapy scikit-learn scipy scrapy seaborn selenium sentence-transformers
sentry-sdk setuptools shapely simplejson six slack-sdk sniffio soupsieve spacy sphinx sqlalchemy sqlmodel sqlparse
starlette statsmodels streamlit structlog sympy tabulate tenacity tensorboard tensorflow textual tiktoken tokenizers
toml tomli tomlkit toolz torch torchvision tornado tox tqdm traitlets transformers trio tweepy twilio twine typer
typing-extensions tzdata tzlocal ujson urllib3 uvicorn uvloop virtualenv vyper wandb watchdog watchfiles webdriver-manager
websocket-client websockets werkzeug wheel wrapt xgboost xlrd xlsxwriter xmltodict yarl zipp zope-interface zstandard
colour flash request pyaml pytests clicks
""".split())

NPM = frozenset("""
ajv anthropic apollo-server async aws-sdk axios babel-core babel-eslint babel-loader bcrypt bcryptjs bluebird body-parser
bootstrap browserify bull bullmq bunyan chai chalk cheerio chokidar classnames clsx color colors commander compression
concurrently connect cookie cookie-parser cors cross-env cross-fetch cross-spawn crypto-js csv-parse cypress d3 dayjs
debug deepmerge depd discord-js dotenv ejs electron elliptic ember enquirer enzyme esbuild eslint ethers eventemitter3
execa express express-session express-validator fast-glob fastify figlet firebase form-data formidable fs-extra glob
globby got graphql gulp handlebars helmet highcharts highlight-js husky immer immutable inquirer ioredis isomorphic-fetch
jest joi jquery js-yaml jsdom jsonwebtoken karma knex koa langchain leaflet lerna less lint-staged lodash lodash-es
luxon mariadb marked material-ui micromatch minimatch minimist mkdirp mocha moment mongodb mongoose morgan multer
mustache mysql mysql2 nanoid needle nestjs next node-fetch node-forge nodemailer nodemon nuxt openai ora p-limit
parcel passport path-to-regexp pg phantomjs pino playwright postcss preact prettier prisma process prop-types puppeteer
pug qs ramda react react-dom react-redux react-router react-router-dom readline redis redux request reselect rimraf
rollup router rxjs sass semver sequelize serve sharp shelljs sinon socket-io source-map sqlite3 stripe styled-components
superagent supertest svelte swagger-ui tailwindcss tape terser three through2 tslib ts-jest ts-node tslint turbo twilio
typeorm typescript ua-parser-js underscore undici uuid validator vite vitest vue vue-router vuex web3 webpack
webpack-cli winston ws xml2js yaml yargs yup zod zustand
""".split())

# Names published to imitate popular packages, or reported as doing so.
KNOWN_TYPOSQUATS_PYPI = frozenset("""
requestss reqeusts request5 requesrs cryptographyy pytzz pydantice numpyy pandy python-sqlite python3-dateutil
jeilyfish colourama djanga libpeshnx
""".split())

KNOWN_TYPOSQUATS_NPM = frozenset("""
crossenv cross-env-js mongose babelcli ffmepg gruntcli http-proxy-js jquery-js nodefabric nodemssql node-openssl
noderequest nodesass nodesqlite opencv-js openssl-js proxy-js shadowsock sqlite-js sqliter sqlserver electorn loadyaml
lodashs discordi-js requestss reqeusts
""".split())
