{# Custom Web UI YARA rules rendered from OPNsense.Karamazov.antivirus.customYaraRules #}
{% if helpers.exists('OPNsense.Karamazov.antivirus.customYaraRules') and OPNsense.Karamazov.antivirus.customYaraRules|trim != '' %}
{{ OPNsense.Karamazov.antivirus.customYaraRules }}
{% else %}
/* No custom Karamazov YARA rules configured in Web UI. */
{% endif %}
