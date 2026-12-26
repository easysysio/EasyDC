#!/bin/bash
# A throwaway Samba AD DC for the tests against a real DC (src/dc_tests.rs),
# used by ci.yml and build.yml.
#
#   samba-dc.sh start IMAGE   provision a DC in a container from IMAGE's own
#                             packages, with the schemas for sudo rules and
#                             SSH keys, and set EASYDC_TEST_DC_PASSWORD
#   samba-dc.sh wait          wait until it answers on LDAPS
#
# Its LDAPS and SMB ports are published on 127.0.0.1, and its name,
# dc1.ci.test, points there, as a client would see it.
set -euo pipefail

case "${1:-}" in
start)
    image="$2"
    # Administrator's password: new on every run, and masked in the logs.
    generated="Ci-$(openssl rand -hex 8)-Dc1!"
    echo "::add-mask::$generated"
    echo "EASYDC_TEST_DC_PASSWORD=$generated" >> "$GITHUB_ENV"
    echo "127.0.0.1 dc1.ci.test dc1" | sudo tee -a /etc/hosts
    # --privileged lets Samba keep the ACLs of SYSVOL in security.* extended
    # attributes.
    docker run -d --name dc --hostname dc1 --privileged \
        -p 127.0.0.1:636:636 -p 127.0.0.1:445:445 \
        -v "$GITHUB_WORKSPACE/src:/easydc:ro" \
        -e ADMIN_PASSWORD="$generated" "$image" bash -c '
            set -e
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -q
            apt-get install -y -q samba-ad-dc samba-ad-provision winbind ldb-tools
            rm -f /etc/samba/smb.conf
            samba-tool domain provision --realm=CI.TEST --domain=CI --server-role=dc \
                --dns-backend=SAMBA_INTERNAL --host-name=dc1 --adminpass="$ADMIN_PASSWORD"
            # The schemas for sudo rules and SSH keys, added as EasyDC tells
            # an admin to: each file in a run of its own, attributes first.
            for part in sudo-attributes sudo-class sshkey-attribute sshkey-class; do
                sed "s/[$]{SCHEMADN}/CN=Schema,CN=Configuration,DC=ci,DC=test/g" /easydc/$part.ldif > /tmp/$part.ldif
                ldbmodify -H /var/lib/samba/private/sam.ldb /tmp/$part.ldif --option="dsdb:schema update allowed"=true
            done
            exec samba --foreground --no-process-group --debug-stdout'
    ;;
wait)
    # The DC makes its own certificate on its first start; LDAPS answers
    # once it has.
    for _ in $(seq 1 90); do
        if openssl s_client -connect 127.0.0.1:636 </dev/null >/dev/null 2>&1; then
            docker exec dc samba --version
            exit 0
        fi
        [[ "$(docker inspect -f '{{.State.Running}}' dc)" = "true" ]] || break
        sleep 4
    done
    docker logs dc
    echo "::error::The Samba DC did not start"
    exit 1
    ;;
*)
    echo "usage: $0 start IMAGE | wait" >&2
    exit 2
    ;;
esac
