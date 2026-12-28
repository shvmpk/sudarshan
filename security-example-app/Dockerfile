# Multi-stage container image for the Sudarshan sample application (embedded framework runtime).
FROM eclipse-temurin:21-jdk AS build
WORKDIR /workspace
COPY . .
RUN ./mvnw -pl security-example-app -am -DskipTests package

FROM eclipse-temurin:21-jre
RUN addgroup --system app && adduser --system --ingroup app app
WORKDIR /app
COPY --from=build /workspace/security-example-app/target/security-example-app-*.jar app.jar
USER app
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
  CMD ["sh", "-c", "curl -fsS http://127.0.0.1:8080/actuator/health | grep -q UP"]
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
