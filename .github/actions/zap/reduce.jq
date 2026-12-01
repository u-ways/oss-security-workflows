# ZAP's traditional-json report reduced to an allow-list of fields, so the
# uploaded native report holds no request or response header or body, no
# otherinfo (rule 10105 writes decoded Basic credentials there) and no
# sequences (which can replay requests). Any field not listed is dropped,
# including fields a later ZAP version adds.
def only($keys): with_entries(select(.key as $k | $keys | index($k)));

only(["@programName", "@version", "@generated"])
+ {site: [.site[]? | only(["@name", "@host", "@port", "@ssl"])
  + {alerts: [.alerts[]? | only(["pluginid", "alertRef", "alert", "name", "riskcode", "confidence", "riskdesc", "desc", "solution", "reference", "cweid", "wascid", "sourceid", "count", "systemic"])
    + {instances: [.instances[]? | only(["uri", "method", "param", "attack", "evidence"])]}]}]}
