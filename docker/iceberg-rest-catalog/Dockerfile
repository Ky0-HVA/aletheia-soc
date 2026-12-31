FROM apache/iceberg-rest-fixture:1.10.1

ARG PG_DRIVER_VERSION=42.7.4
USER root

ADD https://repo1.maven.org/maven2/org/postgresql/postgresql/${PG_DRIVER_VERSION}/postgresql-${PG_DRIVER_VERSION}.jar \
    /opt/extra-jars/postgresql.jar

RUN chmod 0644 /opt/extra-jars/postgresql.jar \
 && find / \( -path /proc -o -path /sys \) -prune -o -name '*.jar' -print 2>/dev/null \
      | tr '\n' ':' > /opt/extra-jars/classpath \
 && test -s /opt/extra-jars/classpath \
 && grep -q 'postgresql.jar' /opt/extra-jars/classpath

USER 1000
ENTRYPOINT ["sh","-c","exec java -Dorg.slf4j.simpleLogger.log.org.apache.iceberg.rest.RESTCatalogServer=warn -cp \"$(cat /opt/extra-jars/classpath)\" org.apache.iceberg.rest.RESTCatalogServer"]
