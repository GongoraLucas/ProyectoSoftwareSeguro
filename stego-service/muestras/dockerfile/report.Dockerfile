FROM alpine:3.21
RUN mkdir -p /app/reports && chmod 0777 /app/reports
WORKDIR /app
CMD ["sleep", "3600"]
