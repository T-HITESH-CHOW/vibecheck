FROM ubuntu:18.04
USER root
ADD . /app
RUN apt-get update && apt-get install -y curl
CMD ["python", "app/main.py"]
