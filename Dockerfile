# Deliberately Misconfigured Test Target for CIS Audit Agent
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    openssh-server \
    sudo \
    passwd \
    iproute2 \
    gawk \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /var/run/sshd /etc/ssh/sshd_config.d /root/.ssh

# Configure root password for test SSH connection
RUN echo 'root:toor' | chpasswd

# 1. Insecure SSH Config (Permit root & password auth)
RUN echo "PermitRootLogin yes" >> /etc/ssh/sshd_config && \
    echo "PasswordAuthentication yes" >> /etc/ssh/sshd_config

# 2. Overly Permissive File Permissions
RUN chmod 0666 /etc/shadow && \
    chmod 0777 /etc/passwd

# 3. Blanket Sudoers NOPASSWD Escalation
RUN echo "ALL ALL=(ALL:ALL) NOPASSWD: ALL" >> /etc/sudoers

# 4. Account with Blank Password
RUN useradd -m -s /bin/bash guestuser && \
    passwd -d guestuser

# 5. Insecure Password Expiration Policy
RUN sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   99999/' /etc/login.defs || echo "PASS_MAX_DAYS   99999" >> /etc/login.defs

# 6. World-Writable System File
RUN touch /etc/insecure_config.conf && chmod 0777 /etc/insecure_config.conf

# 7. Missing/Disabled Unattended Upgrades
RUN rm -f /etc/apt/apt.conf.d/20auto-upgrades

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]
