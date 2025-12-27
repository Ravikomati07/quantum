def map_to_mitre(dynamic_features):
    """
    Maps dynamic sandbox behavior to MITRE ATT&CK techniques
    """

    mitre = []

    file_writes, process_spawns, network_attempts, persistence = dynamic_features

    if process_spawns > 0:
        mitre.append(("T1059", "Command and Scripting Interpreter"))

    if file_writes > 0:
        mitre.append(("T1105", "Ingress Tool Transfer / File Write"))

    if network_attempts > 0:
        mitre.append(("T1071", "Application Layer Protocol"))

    if persistence:
        mitre.append(("T1547", "Boot or Logon Autostart Execution"))

    return mitre
