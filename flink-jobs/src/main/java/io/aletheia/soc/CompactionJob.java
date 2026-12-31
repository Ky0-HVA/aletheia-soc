package io.aletheia.soc;

import org.apache.flink.util.ParameterTool;
import org.apache.hadoop.conf.Configuration;
import org.apache.iceberg.Table;
import org.apache.iceberg.catalog.Catalog;
import org.apache.iceberg.catalog.TableIdentifier;
import org.apache.iceberg.expressions.Expressions;
import org.apache.iceberg.flink.CatalogLoader;
import org.apache.iceberg.flink.actions.Actions;

import java.util.HashMap;
import java.util.Map;

public class CompactionJob {
    public static void main(String[] args) throws Exception {
        ParameterTool p = ParameterTool.fromArgs(args);
        String catalogUri   = p.getRequired("catalog-uri");
        String warehouse    = p.getRequired("warehouse");
        String table        = p.get("table", "soc.events");
        long   targetSize   = Long.parseLong(p.get("target-file-size-bytes", "134217728"));
        int    maxAgeDays   = Integer.parseInt(p.get("max-age-days", "400"));
        String catalogToken = Secrets.optionalEnv("CATALOG_TOKEN", "");

        String s3Endpoint   = p.get("s3-endpoint", "");
        if (s3Endpoint.isEmpty()) {
            throw new IllegalArgumentException(
                "--s3-endpoint is required — S3FileIO resolves to real AWS S3 without it. "
                + "The CronJob passes it from the aletheia-object-store ConfigMap.");
        }

        if (table.endsWith("_archive")) {
            throw new IllegalArgumentException(
                "Refusing to compact archive table " + table
                + " — those files are WORM-locked. Compaction must only "
                + "touch the hot table.");
        }

        Map<String, String> props = new HashMap<>();
        props.put("uri", catalogUri);
        props.put("warehouse", warehouse);
        props.put("io-impl", "org.apache.iceberg.aws.s3.S3FileIO");
        props.put("s3.path-style-access", "true");
        props.put("s3.endpoint", s3Endpoint);
        if (!catalogToken.isEmpty()) {
            props.put("token", catalogToken);
        }

        CatalogLoader catalogLoader = CatalogLoader.rest("aletheia", new Configuration(), props);
        Catalog catalog = catalogLoader.loadCatalog();
        Table icebergTable = catalog.loadTable(TableIdentifier.parse(table));

        long cutoffMicros = (System.currentTimeMillis() - maxAgeDays * 86400_000L) * 1000L;
        Actions.forTable(icebergTable)
            .rewriteDataFiles()
            .targetSizeInBytes(targetSize)
            .filter(Expressions.greaterThanOrEqual("time", cutoffMicros))
            .execute();

        icebergTable.refresh();
        try {
            icebergTable.expireSnapshots()
                .expireOlderThan(System.currentTimeMillis() - 86400_000L)
                .retainLast(5)
                .commit();
        } catch (Exception e) {
            System.out.println("[compaction] expire_snapshots skipped: " + e.getMessage());
        }
        try {
            icebergTable.rewriteManifests().rewriteIf(m -> true).commit();
        } catch (Exception e) {
            System.out.println("[compaction] rewrite_manifests skipped: " + e.getMessage());
        }

        System.out.println("[compaction] DONE table=" + table
                         + " max_age=" + maxAgeDays + "d target_size=" + targetSize);
    }
}
