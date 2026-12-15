# Dockerfile to create a container with the IM service
FROM ubuntu:26.04
ARG BRANCH=devel
LABEL maintainer="Miguel Caballer <micafer1@upv.es>"
LABEL version="2.1.0"
LABEL description="Container image to run the IM service. (http://www.grycap.upv.es/im)"
EXPOSE 8800

# Ensure system is up to date with mandatory python packages installed
RUN apt-get update && apt-get install --no-install-recommends -y ca-certificates patch wget python3 openssh-client sshpass vim libmysqlclient24 python3-mysqldb && \
     apt-get clean && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* && rm -rf ~/.cache/

# Install IM
RUN apt-get update && apt-get install --no-install-recommends -y python3-setuptools python3-pip python3-packaging python3-typing-extensions python3-jaraco.functools git && \
     pip3 install --break-system-packages msrest msrestazure azure-common azure-mgmt-storage "azure-mgmt-compute<38.0.0" "azure-mgmt-network<31.0.0" azure-mgmt-resource azure-mgmt-dns azure-identity && \
     pip3 install --break-system-packages pyOpenSSL pymongo ansible==12.3.0&& \
     pip3 install --no-cache-dir --break-system-packages git+https://github.com/micafer/tosca-parser@im && \
     pip3 install --no-cache-dir --break-system-packages git+https://github.com/apache/libcloud && \
     pip3 install --break-system-packages git+https://github.com/grycap/im@$BRANCH "typing_extensions==4.15.0" && \
     apt-get purge -y python3-pip python3-setuptools python3-pkg-resources git && \
     apt-get autoremove -y && apt-get clean && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* && rm -rf ~/.cache/

# Copy im configuration files
RUN mkdir /etc/im
RUN wget https://raw.githubusercontent.com/grycap/im/${BRANCH}/etc/im.cfg -O /etc/im/im.cfg
RUN wget https://raw.githubusercontent.com/grycap/im/${BRANCH}/etc/logging.conf -O /etc/im/logging.conf


# Set the VM_NUM_USE_CTXT_DIST to 3 for the tests
RUN sed -i -e 's/VM_NUM_USE_CTXT_DIST = 30/VM_NUM_USE_CTXT_DIST = 3/g' /etc/im/im.cfg

# Trust the TR-Grid CA 2024 used by some OIDC issuers
COPY tr-grid-ca-2024.crt /usr/local/share/ca-certificates/tr-grid-ca-2024.crt
RUN update-ca-certificates

# Copy a ansible.cfg with correct minimum values
COPY ansible.cfg /etc/ansible/ansible.cfg

# Start IM service
CMD /usr/local/bin/im_service
