import os
import yaml
import asyncio
import traceback
import subprocess
from nodal_sdk import Mitigator
from nodal_sdk.mitigator import Mitigation


async def main():
    cf = "isolater.yaml"
    conf = None
    if os.path.isfile(cf):
        print("loading config from " + cf, flush=True)
        with open(cf, "r") as f:
            conf = yaml.safe_load(f)
    else:
        with open(cf, "w") as fout:
            fout.write('COMPONENT_NAME: "" # Component name configured in your ghost\n')
            fout.write(
                'COMPONENT_TOKEN: "" # Component token configured in your ghost\n'
            )
            fout.write(
                'COMPONENT_IP: "127.0.0.1" # Addr where brain can reach this component\n'
            )
            fout.write(
                "LISTEN_PORT: 2000  # Port for brain to connect to this component on\n"
            )
            fout.write(
                'GHOST_URL: "http://localhost:8080/api/components/handshake" # usually https://<ghost fqdn>/api/components/handshake\n'
            )
            fout.write(
                '# CONNECT_BRAIN_URI: "https://brain.example.com:3334" # connect to brain, for when it cannot reach us\n'
                '# CA_CERT: "ca.crt" # trust only this CA; by default it is the one from ghost\n'
            )
        print("wrote config file " + cf + " in local dir, please edit it")
        exit(1)

    mitigator = Mitigator(conf["COMPONENT_NAME"], conf.get("LISTEN_PORT"))
    await mitigator.register(
        conf.get("COMPONENT_IP"),
        conf["GHOST_URL"],
        conf["COMPONENT_TOKEN"],
        ca_cert=conf.get("CA_CERT"),
        connect_brain_uri=conf.get("CONNECT_BRAIN_URI"),
    )

    async def enable(mitigation: Mitigation) -> Mitigation | None:
        data = mitigation.get_data()
        if "Isolation" in data["targets"]:
            tag = data["tag"]
            target = data["targets"]["Isolation"]
            int_ip = target["ip"]

            print(f"Cyberbrain casts <<shun>> on {int_ip}!")

            try:
                p = subprocess.run(
                    [
                        "ufw",
                        "insert",
                        "1",
                        "deny",
                        "from",
                        int_ip,
                        "to",
                        "any",
                    ],
                    capture_output=True,
                    text=True,
                )

                p = subprocess.run(
                    [
                        "ufw",
                        "insert",
                        "1",
                        "deny",
                        "to",
                        int_ip,
                    ],
                    capture_output=True,
                    text=True,
                )

                mitigation.set_enabled()
                print(f"Successfully added UFW rules to shun {int_ip}")
                print(f"Killing any existing sockets with {int_ip}...")
                p = subprocess.run(
                    [
                        "ss",
                        "-K",
                        "dst",
                        int_ip,
                    ],
                    capture_output=True,
                    text=True,
                )
                p = subprocess.run(
                    [
                        "ss",
                        "-K",
                        "src",
                        int_ip,
                    ],
                    capture_output=True,
                    text=True,
                )

                return mitigation

            except Exception as e:
                print(f"Error adding UFW rules: {e}")

    async def disable(mitigation: Mitigation) -> Mitigation | None:
        data = mitigation.get_data()
        if "Isolation" in data["targets"]:
            tag = data["tag"]
            target = data["targets"]["Isolation"]
            int_ip = target["ip"]

            print(f"Removing UFW rules for {int_ip}")
            try:
                p = subprocess.run(
                    ["ufw", "delete", "deny", "from", int_ip, "to", "any"],
                    capture_output=True,
                    text=True,
                )
                p = subprocess.run(
                    ["ufw", "delete", "deny", "to", int_ip],
                    capture_output=True,
                    text=True,
                )

                mitigation.set_disabled()
                print(f"Successfully removed UFW rules for {int_ip}")
                return mitigation
            except Exception as e:
                print(f"Error removing UFW rules: {e}")

    async def refresh(_: Mitigation) -> Mitigation | None:
        # this gets called when the brain extends expiry on an existing mitigation
        # nothing to do here unless you want to double check the existing rule
        # SDK automatically extends the expiry
        pass

    while True:
        try:
            await mitigator.handle(enable, disable, refresh)
        except Exception as e:
            traceback.print_exception(e)


if __name__ == "__main__":
    asyncio.run(main())
